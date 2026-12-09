import zipfile, tarfile, os, lzma, io, sys, subprocess, shutil
os.chdir(sys.argv[1]); B=sys.argv[2]
text=(b"hello unblob sample line\n"*400)
open("payload.txt","wb").write(text)
rnd=os.urandom(3000)
open("rnd.bin","wb").write(rnd)
with zipfile.ZipFile("s.zip","w",zipfile.ZIP_DEFLATED) as z: z.writestr("a/hello.txt",text); z.writestr("b.txt",b"bbb"*100)
with tarfile.open("s.tar.gz","w:gz") as t: t.add("payload.txt")
subprocess.run([B+"/7z.exe","a","s.7z","payload.txt","-bso0"],check=True)
open("s.txt.xz","wb").write(lzma.compress(text))
for tool,ext in (("zstd","zst"),("lz4","lz4")):
    subprocess.run([B+f"/{tool}.exe","-f","payload.txt"]+(["-o",f"s.txt.{ext}"] if tool=="zstd" else [f"s.txt.{ext}"]),check=True)
z=io.BytesIO()
with zipfile.ZipFile(z,"w",zipfile.ZIP_DEFLATED) as zz: zz.writestr("carved.txt",text)
open("carve.bin","wb").write(rnd+z.getvalue()+os.urandom(500))
ti=tarfile.TarInfo("a:b?.txt"); d=b"winbad content\n"*50; ti.size=len(d)
ti2=tarfile.TarInfo("ok.txt"); ti2.size=3
with tarfile.open("badname.tar","w") as t: t.addfile(ti,io.BytesIO(d)); t.addfile(ti2,io.BytesIO(b"ok\n"))
os.remove("rnd.bin")
