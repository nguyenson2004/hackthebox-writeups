# Epsilon

- **Loại:** Machine
- **OS:** Linux
- **Độ khó:** Medium
- **Trạng thái:** Retired

## Tóm tắt (Attack Path)

`Nmap (Port 5000)` → `ffuf (Phát hiện thư mục .git lộ)` → `git-dumper (Dump source code)` → `Phân tích git log (Tìm thấy AWS credentials trong track_api_CR_148.py)`

---

# 1. Reconnaissance

## 1.1 Nmap

Quét toàn bộ các cổng TCP đang mở trên máy mục tiêu:

```bash
sudo nmap -T4 -sT 10.129.96.151 -p-
```

![step-01](images/step-01.png)

## 1.2 Fuzzing đường dẫn với ffuf

Kiểm tra các endpoint/thư mục ẩn trên dịch vụ web chạy ở cổng `5000`:

![step-02](images/step-02.png)

```bash
ffuf -u http://10.129.96.151:5000/FUZZ -w /usr/share/wordlists/dirb/common.txt -fc 404 -s
```

![step-03](images/step-03.png)

## 1.3 Khai thác thư mục .git bị lộ (git-dumper)

Sử dụng `git-dumper` để tải toàn bộ repository `.git` về máy phân tích:

![step-04](images/step-04.png)

![step-05](images/step-05.png)

Tìm kiếm thông tin nhạy cảm (`password`, `secret`, `key`, `api`) trong lịch sử commit:

```bash
git log -p | grep -i "password\|secret\|key\|api"
```

![step-06](images/step-06.png)

Kiểm tra chi tiết lịch sử commit của tệp `track_api_CR_148.py`:

```bash
git --no-pager log -p track_api_CR_148.py
```

Kết quả tìm thấy AWS credentials được hardcode trong commit cũ:

```python
+session = Session(
+    aws_access_key_id='AQLA5M37BDN6FJP76TDC',
+    aws_secret_access_key='OsK0o/glWwcjk2U3vVEowkvq5t4EiIreB+WdFo1A',
+    region_name='us-east-1',
+    endpoint_url='http://cloud.epsilong.htb')
+aws_lambda = session.client('lambda')
```

![step-07](images/step-07.png)
