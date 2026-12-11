# [LAB-XX] Tên Bài Lab Thực Hành

**Ngày thực hiện:** YYYY-MM-DD | **Thời lượng:** X giờ | **Môi trường:** Ubuntu Server / Windows Git Bash

## 1. Mục tiêu & Kiến trúc Hệ thống (Objective & Topology)

- **Mục tiêu kỹ thuật:** (Ví dụ: Cô lập dịch vụ web nội bộ bằng `systemd` và chỉ cho phép truy cập qua SSH Tunneling).
- **Sơ đồ kết nối / Luồng dữ liệu:**
  ```text
  [Client: 192.168.1.50] ===(SSH Port 2222)===> [Server: 192.168.1.100] ---> [127.0.0.1:9090]
  ```

## 2. Các bước Triển khai Cốt lõi (Implementation)

_(Chỉ ghi lại các cấu hình/câu lệnh quan trọng nhất kèm giải thích ngắn gọn tại sao dùng tham số đó)_

```bash
# Ví dụ lệnh cấu hình chính
```

## 3. Kiểm thử & Bằng chứng Hoạt động (Verification)

- **Lệnh kiểm chứng:** (Ví dụ: `ss -tlpn`, `systemd-analyze security`, `nmap`, `curl`)
- **Kết quả thực tế thu được:**

```text
(Dán đoạn output thực tế từ terminal chứng minh hệ thống chạy đúng thiết kế)
```

## 4. Sự cố Gặp phải & Quá trình Gỡ lỗi (Troubleshooting / Break-Fix Log)

_(Phần quan trọng nhất thể hiện tư duy Engineer — ghi lại mọi lỗi bạn gặp phải)_

- **Hiện tượng lỗi:** (Ví dụ: `Received disconnect from 127.0.0.1: no authentication methods enabled`)
- **Công cụ dùng để điều tra:** (`journalctl -u ssh`, `sshd -T`, `ss`)
- **Nguyên nhân gốc rễ (Root Cause):** Giải thích tại sao hệ thống báo lỗi đó.
- **Cách khắc phục:** Đã sửa như thế nào.

## 5. Bài học Bảo mật Rút ra (Security Takeaways)

- Nếu cấu hình sai bước này, kẻ tấn công có thể khai thác theo hướng nào?
- Biện pháp phòng thủ cốt lõi đã áp dụng là gì?
