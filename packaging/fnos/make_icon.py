#!/usr/bin/env python3
"""Generate the InkClean （墨清） fnOS icon.
Design: deep-ink rounded square, cream broom sweeping diagonally with gold
binding and dust sparkles, vermilion seal with 清. Drawn at 1024, downscaled."""
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont
import math
S=1024; INK=(30,38,44,255); PAPER=(246,240,226,255); SEAL=(196,52,40,255)
CREAM=(240,226,196,255); GOLD=(201,162,75,255); TEAL=(64,150,140,255)
FONT="/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc"
def draw():
    img=Image.new("RGBA",(S,S),(0,0,0,0)); d=ImageDraw.Draw(img)
    d.rounded_rectangle([0,0,S,S],radius=200,fill=INK)
    # broom handle: thick diagonal line from top-right to center
    d.line([760,150,470,470],fill=TEAL,width=64)
    d.ellipse([724,114,796,186],fill=TEAL)
    # binding band
    d.polygon([(400,430),(540,570),(470,640),(330,500)],fill=GOLD)
    # bristles: fan of tapered lines from binding to bottom-left arc
    cx,cy=400,540
    for i in range(13):
        ang=math.radians(112+i*7)  # fan pointing down-left
        ex=cx+math.cos(ang)*330; ey=cy+math.sin(ang)*330
        d.line([cx,cy,ex,ey],fill=CREAM,width=30)
        d.ellipse([ex-15,ey-15,ex+15,ey+15],fill=CREAM)
    # redraw binding over bristle roots
    d.polygon([(400,430),(540,570),(470,640),(330,500)],fill=GOLD)
    d.line([760,150,470,470],fill=TEAL,width=64)
    # dust sparkles
    for (x,y,r) in [(250,300,20),(170,470,15),(330,190,14),(820,420,16)]:
        d.polygon([(x,y-r),(x+r//3,y-r//3),(x+r,y),(x+r//3,y+r//3),(x,y+r),(x-r//3,y+r//3),(x-r,y),(x-r//3,y-r//3)],fill=GOLD)
    # seal with 清
    seal=[668,700,856,888]
    d.rounded_rectangle(seal,radius=36,fill=SEAL)
    try:
        font=ImageFont.truetype(FONT,132)
        d.text(((seal[0]+seal[2])/2,(seal[1]+seal[3])/2),"清",font=font,fill=PAPER,anchor="mm")
    except OSError: pass
    return img
def main():
    here=Path(__file__).resolve().parent
    img=draw()
    img.resize((256,256),Image.LANCZOS).save(here/"ICON_256.PNG")
    img.resize((64,64),Image.LANCZOS).save(here/"ICON.PNG")
    ui=here/"app"/"ui"/"images"; ui.mkdir(parents=True,exist_ok=True)
    img.resize((256,256),Image.LANCZOS).save(ui/"icon_256.png")
    img.resize((64,64),Image.LANCZOS).save(ui/"icon_64.png")
    root=here.parent.parent
    web=root/"internal"/"web"; web.mkdir(parents=True,exist_ok=True)
    img.resize((256,256),Image.LANCZOS).save(web/"icon.png")
    print("icons done")
if __name__=="__main__": main()
