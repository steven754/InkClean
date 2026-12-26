// Package helper 是墨清的 root 特权助手。
//
// 架构（0.2.0 起）：飞牛授权目录选择器不允许授权 @appdata/@appshare
// 系统目录，非 root 包用户无法访问卸载残留。因此拆成两个进程：
//   - helper 以 root 运行，只接受固定枚举操作（扫描/清理/回收站/恢复/
//     清空/记录），不监听任何网络端口，只走本地 Unix socket；
//   - Web 进程降权到包用户运行，只绑飞牛统一网关 Unix socket，
//     通过 helper socket 调用上述操作，自身无权直接动残留目录。
//
// helper 的安全边界：
//   - socket 用 SO_PEERCRED 校验调用方 uid，只接受 Web 包用户（与 root 本身）；
//   - 操作是固定枚举，没有任意命令/任意路径读写接口；
//   - 路径白名单在 clean.Scanner 内严格校验：只允许各卷
//     @appdata/@appshare 的直接子项，系统黑名单、路径穿越、symlink
//     逃逸、已装/运行中/自身数据一律拒绝（见 clean.validateTarget）。
package helper

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"syscall"
	"time"

	"github.com/steven754/InkClean/internal/clean"
)

// 固定枚举操作。新增操作必须同步更新审核说明。
const (
	OpScan    = "scan"
	OpClean   = "clean"
	OpTrash   = "trash"
	OpRestore = "restore"
	OpEmpty   = "empty"
	OpRecords = "records"
)

type request struct {
	Op    string   `json:"op"`
	Paths []string `json:"paths,omitempty"`
	Mode  string   `json:"mode,omitempty"`
	ID    string   `json:"id,omitempty"`
	Actor string   `json:"actor,omitempty"`
}

type response struct {
	OK      bool               `json:"ok"`
	Error   string             `json:"error,omitempty"`
	Scan    *clean.ScanResult  `json:"scan,omitempty"`
	Record  *clean.Record      `json:"record,omitempty"`
	Trash   []clean.TrashEntry `json:"trash,omitempty"`
	Records []clean.Record     `json:"records,omitempty"`
}

// Server 是 root helper 服务端。
type Server struct {
	Scanner    *clean.Scanner
	SocketPath string
	// AllowedUID 是 Web 包用户的 uid；调用方 uid 必须等于它或为 0。
	// 小于 0 表示不校验（仅供本地测试，生产由 cmd/main 注入）。
	AllowedUID int
}

func peerUID(conn net.Conn) (int, error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return -1, fmt.Errorf("非 Unix 连接")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return -1, err
	}
	uid := -1
	var credErr error
	err = raw.Control(func(fd uintptr) {
		cred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		if err != nil {
			credErr = err
			return
		}
		uid = int(cred.Uid)
	})
	if err != nil {
		return -1, err
	}
	return uid, credErr
}

// Serve 监听 helper socket 并处理请求；监听失败返回错误供上层重试。
func (s *Server) Serve() error {
	_ = os.Remove(s.SocketPath)
	ln, err := net.Listen("unix", s.SocketPath)
	if err != nil {
		return err
	}
	// socket 文件只给属主与同组；真正的访问控制是 SO_PEERCRED 校验。
	_ = os.Chmod(s.SocketPath, 0o660)
	log.Printf("墨清 helper（root）监听本地 socket %s，允许调用 uid=%d", s.SocketPath, s.AllowedUID)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handle(conn)
	}
}

func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Minute))
	uid, err := peerUID(conn)
	if err != nil {
		log.Printf("helper 拒绝连接：读取调用方 uid 失败：%v", err)
		return
	}
	if s.AllowedUID >= 0 && uid != s.AllowedUID && uid != 0 {
		log.Printf("helper 拒绝连接：调用方 uid=%d 不在白名单（允许 %d）", uid, s.AllowedUID)
		return
	}
	dec := json.NewDecoder(bufio.NewReader(conn))
	enc := json.NewEncoder(conn)
	var req request
	if err := dec.Decode(&req); err != nil {
		_ = enc.Encode(response{Error: "请求格式错误"})
		return
	}
	resp := s.dispatch(req)
	_ = enc.Encode(resp)
}

func (s *Server) dispatch(req request) response {
	switch req.Op {
	case OpScan:
		res := s.Scanner.Scan()
		return response{OK: true, Scan: &res}
	case OpClean:
		rec, err := s.Scanner.Clean(req.Paths, req.Mode, req.Actor)
		if err != nil {
			return response{Error: err.Error()}
		}
		return response{OK: true, Record: &rec}
	case OpTrash:
		return response{OK: true, Trash: s.Scanner.TrashList()}
	case OpRestore:
		rec, err := s.Scanner.Restore(req.ID, req.Actor)
		if err != nil {
			// 恢复失败也带回记录，UI 要展示失败原因。
			return response{Error: err.Error(), Record: &rec}
		}
		return response{OK: true, Record: &rec}
	case OpEmpty:
		rec, err := s.Scanner.EmptyTrash(req.Actor)
		if err != nil {
			return response{Error: err.Error()}
		}
		return response{OK: true, Record: &rec}
	case OpRecords:
		return response{OK: true, Records: s.Scanner.Records()}
	default:
		return response{Error: "未知操作，拒绝执行"}
	}
}

// Client 是 Web 进程侧的 helper 客户端，实现 web.Service 接口。
type Client struct {
	SocketPath string
}

func (c *Client) call(req request) (response, error) {
	conn, err := net.DialTimeout("unix", c.SocketPath, 5*time.Second)
	if err != nil {
		return response{}, fmt.Errorf("墨清 helper 未就绪，请重启墨清后重试（%v）", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Minute))
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		return response{}, err
	}
	var resp response
	if err := json.NewDecoder(bufio.NewReader(conn)).Decode(&resp); err != nil {
		return response{}, fmt.Errorf("墨清 helper 无响应，请重启墨清后重试")
	}
	if !resp.OK && resp.Record == nil {
		if resp.Error == "" {
			resp.Error = "墨清 helper 执行失败"
		}
		return resp, fmt.Errorf("%s", resp.Error)
	}
	return resp, nil
}

func (c *Client) Scan() (clean.ScanResult, error) {
	resp, err := c.call(request{Op: OpScan})
	if err != nil {
		return clean.ScanResult{}, err
	}
	return *resp.Scan, nil
}

func (c *Client) Clean(paths []string, mode, actor string) (clean.Record, error) {
	resp, err := c.call(request{Op: OpClean, Paths: paths, Mode: mode, Actor: actor})
	if err != nil {
		return clean.Record{}, err
	}
	return *resp.Record, nil
}

func (c *Client) TrashList() ([]clean.TrashEntry, error) {
	resp, err := c.call(request{Op: OpTrash})
	if err != nil {
		return nil, err
	}
	if resp.Trash == nil {
		return []clean.TrashEntry{}, nil
	}
	return resp.Trash, nil
}

func (c *Client) Restore(id, actor string) (clean.Record, error) {
	resp, err := c.call(request{Op: OpRestore, ID: id, Actor: actor})
	if resp.Record != nil {
		if resp.Error != "" {
			return *resp.Record, fmt.Errorf("%s", resp.Error)
		}
		return *resp.Record, nil
	}
	return clean.Record{}, err
}

func (c *Client) EmptyTrash(actor string) (clean.Record, error) {
	resp, err := c.call(request{Op: OpEmpty, Actor: actor})
	if err != nil {
		return clean.Record{}, err
	}
	return *resp.Record, nil
}

func (c *Client) Records() ([]clean.Record, error) {
	resp, err := c.call(request{Op: OpRecords})
	if err != nil {
		return nil, err
	}
	if resp.Records == nil {
		return []clean.Record{}, nil
	}
	return resp.Records, nil
}
