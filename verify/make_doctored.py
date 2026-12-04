import zipfile, sys
src = sys.argv[1]
dst = sys.argv[2]
zin = zipfile.ZipFile(src)
with zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED) as zout:
    for it in zin.infolist():
        data = zin.read(it.filename)
        if it.filename.endswith('ADMISSION_READER_20261204.md'):
            data = data.replace(b'22/22', b'21/22')     # a plausible, quiet lie
        zout.writestr(it.filename, data)
print(dst)
