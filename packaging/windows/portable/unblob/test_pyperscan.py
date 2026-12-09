import mmap, sys, tempfile
from pyperscan import Flag, Pattern, Scan, StreamDatabase

class H:  # stand-in for a unblob Handler
    def __init__(s, n): s.n = n

zip_h, png_h = H("zip"), H("png")
db = StreamDatabase(
    Pattern(rb"PK\x03\x04", Flag.SOM_LEFTMOST, Flag.DOTALL, tag=zip_h),
    Pattern(rb"\x89PNG\r\n\x1a\n", Flag.SOM_LEFTMOST, Flag.DOTALL, tag=png_h),
    Pattern(rb"ab.{2}cd", Flag.SOM_LEFTMOST, Flag.DOTALL, tag=H("dotall")),
)
hits = []
def cb(ctx, handler, offset, end):
    ctx.append((handler.n, offset, end)); return Scan.Continue
data = b"xx" + b"PK\x03\x04" + b"\0"*10 + b"\x89PNG\r\n\x1a\n" + b"ab\n\ncd"
sc = db.build(hits, cb)
# chunked scan via memoryview of an mmap'd file, like unblob
with tempfile.TemporaryFile() as f:
    f.write(data); f.flush()
    with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m, memoryview(m) as mv:
        for i in range(0, len(data), 7):
            sc.scan(mv[i:i+7])
print(hits)
assert hits == [("zip",2,6),("png",16,24),("dotall",24,30)], hits
# Terminate + reset
hits2=[]
sc2 = db.build(hits2, lambda c,h,o,e: (c.append(o), Scan.Terminate)[1])
assert sc2.scan(data) == Scan.Terminate; sc2.reset()
print("OK", sys.version)
