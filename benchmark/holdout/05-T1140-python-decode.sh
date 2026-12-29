# id: H-T1140-python-decode
# attack: T1140
# tactic: defense-evasion
# name: Giải mã payload bằng Python rồi chạy (không dùng lệnh base64)
# executor: victim-user
python3 -c "import base64,subprocess;subprocess.run(base64.b64decode('aWQ7IHVuYW1lIC1h').decode(),shell=True,capture_output=True)"
