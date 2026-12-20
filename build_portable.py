"""Build from a Windows x64 Python 3.12 embeddable zip and pip --target folder."""
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

root = Path(__file__).resolve().parent
libs = root / '.portable-libs'
assert (libs / 'waitress').is_dir() and (libs / 'qrcode').is_dir()
with ZipFile(root / '.portable-python.zip') as runtime, ZipFile(
        root / 'Church-PC-Windows-x64.zip', 'w', ZIP_DEFLATED) as out:
    assert 'python312._pth' in runtime.namelist()
    for name in runtime.namelist():
        if name != 'python312._pth':
            out.writestr('runtime/' + name, runtime.read(name))
    out.writestr('runtime/python312._pth', 'python312.zip\n.\n..\npackages\nimport site\n')
    for file in libs.rglob('*'):
        rel = file.relative_to(libs)
        if file.is_file() and rel.parts[0] != 'bin' and '__pycache__' not in rel.parts:
            out.write(file, 'runtime/packages/' + rel.as_posix())
    for folder, pattern in [('templates','*.html'), ('static','*'), ('blueprints','*.py'), ('utils','*.py')]:
        for file in (root / folder).rglob(pattern):
            if file.is_file() and file.name != 'test.html':
                out.write(file, file.relative_to(root))
    for name in ['app.py','extensions.py','models.py','church_pc.py','READ FIRST.txt']:
        out.write(root / name, name)
    for name, option in [('START CHURCH',''), ('Set up ATEM','--setup'), ('Edit camera names and times','--inputs')]:
        out.writestr(name+'.cmd', '@echo off\r\ncd /d "%~dp0"\r\n"runtime\\python.exe" -B -u church_pc.py '+option+'\r\nif errorlevel 1 pause\r\n')
