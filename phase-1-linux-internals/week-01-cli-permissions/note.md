# Tóm tắt kiến thức gốc sách how linux works

**Lưu ý:**

# 1. về lệnh ls với ls -l (Một lệnh chỉ liệt kê tên các con bên trong thư mục, một lệnh thì cần liệt kê tên + các thông tin về quyền, owner, group owner, date)

- Khi chỉ cần liệt kê danh sách tên các con bên trong (thì kernel cần thực hiện truy vấn như thế nào, lại sao lại chỉ cần quyền r mà không cần quyền x ????
  **Quay về vấn đề cốt lõi: cách mà FS lưu trữ dữ liệu trên ổ cứng thông qua inode và Directory Entry (Dentry)**
  - Một thư mục thực chất chỉ là một ánh xạ đơn giản:[Tên tệp] <---> [Số Inode] (Inode dưới disk mới thực sự lưu trữ metadata và con trỏ tới khối dữ liệu).
  - Quyền read đối với directory chỉ cho phép đọc các inode của chính nó, inode này trỏ đến các data block chứa một danh sách gồm các cấu trúc Directory Entry gồm (Inode Number - số hiệu inode của file/dir con),Name - Tên của file/dir con => nó chỉ biết tên các con của nó
  - Quyền x (Execute / Search): Cho phép Kernel đi xuyên qua thư mục để truy xuất cấu trúc Inode của tệp con bên trong, với điều kiện tiến trình phải biết trước chính xác tên tệp đó

# 2. Lệnh cat - đọc file

- Tiến trình cat gọi system call openat(/opt/secret_vault/api_key.txt", O_RDONLY)
- Khi truyền vào đường dẫn đầy đủ thì kernel sẽ phân giải và xác định tên file, vì thế mà tiến trình không cần duyệt danh sách để tìm tên file nữa, vì thế mà không cần phải quyền r trên thư mục
- Tuy nhiên để có thể đi xuyên qua thư mục để ánh xạ tên tệp đến inode của nó. Lúc này chỉ cần user có quyền đọc trên file

### => Quyền r là quyền đọc nội dung danh sách của thư mục; quyền x là quyền sử dụng thư mục như một trạm trung chuyển để chạm tới Inode bên trong.

# Câu hỏi liên quan đến special bit.

## 1. Tại sao Kernel lại xử lý bit SUID trên ELF binary với trên Shell Script lại hoàn toàn khác nhau?

- Đối với ELF binary thì Kernel mở tệp thông qua một File Descriptor (FD) duy nhất, thực hiện khóa việc ghi (ETXTBSY - Text file busy) và đọc và nạp thẳng nội dung nhị phân vào RAM, đảm bảo tính toàn vẹn giữa lúc kiểm tra bit SUID và lúc thực thi
- Tuy nhiên đối với Shell Script thì ngược lại, CPU không hiểu được ngôn ngữ kịch bản (if, then, echo,..) nên Kernel chỉ đóng vai trò trung gian, Kernel chỉ đọc dòng đầu tiên (#!/bin/bash), đóng tệp lại, rồi thực thi trình thông dịch /bin/bash và truyền đường dẫn dạng chuỗi của tệp script làm tham số cho /bin/bash tự mở lại lần thứ hai.
  **=> Nó là hai loại file với định dạng khác nhau nên kernel phải xử lý dữ liệu theo hai cơ chế khác nhau**

## 2. Tại sao bit SUID lại bị kernel vô hiệu hóa trên tệp kịch bản Shell Script?

Từ góc độ kỹ thuật thì có hai lỗ hổng nghiêm trọng ở tầng ứng dụng và không thể vá triệt để nếu cho phép SUID trên script.

1. Lỗ hổng Race Condition (TOCTOU Time to check - Time to use):
   Quá trình chạy một script diễn ra ở hai bước tách biệt
   B1: (Kernel mở file): Kernel kiểm tra quyền và bit SUID của script.sh, sau đó đọc dòng đầu tiên !#/bin/sh, sau đó đóng file và khởi chạy /bin/sh với tham số đường dẫn chuỗi "./script.sh"
   B2 (Interpreter mở lại file): Tiến trình /bin/sh lúc này đã mang quyền root (nếu Kernel cho phép SUID) mới tuwh mình gọi open(./script.sh) để đọc lệnh và thực thi.
   => Giữa lúc đóng file và mở file thì attacker đã thực hiện tráo file script.sh (Hoặc đổi symlink) trỏ sang một file chứa mã độc. /bin/sh sẽ thực thi mã độc dưới quyền của root.

2.Thao túng môi trường thực thi

- Khác với mã ELF được biên dịch dưới cấu trúc tĩnh,trình thông dịch shell bị chi phối sâu sắc bởi biến môi trường và cách phân tích cú pháp

### Thao túng PATH:

Trong tệp script mẫu, quản trị viên viết systemctl restart networking (không ghi đường dẫn tuyệt đối /usr/bin/systemctl). Kẻ tấn công chỉ cần tạo một tệp giả tên là systemctl trong thư mục /tmp (chứa lệnh mở shell root), sau đó chạy:bash
PATH=/tmp:$PATH /usr/local/bin/restart_net.sh

### Thao túng IFS (Internal Field Separator):

Kẻ tấn công có thể đổi ký tự phân tách từ mặc định sang dấu / (ví dụ IFS=/), khiến lệnh /usr/bin/systemctl bị hiểu nhầm thành lệnh usr với tham số bin systemctl, cho phép thực thi tệp giả mạo tên usr trong thư mục hiện tại.

## 3. Nếu hệ điều hành cho phép bật SUID trên Shell Script thì có thể xảy ra lỗ hổng bảo mật chế người nào.

# Thẻ Sticky bit và quyền ghi trên các file con bên trong thư mục

- Thẻ sticky bit với mục đích để ngăn chặn các các user trong thư mục đó xóa/ rename các file dữ liệu của nhau.
- Tuy nhiên có không ảnh hưởng đển các quyền đọc, ghi và thực thi trên từng file con.
- fs.protected_regular ngăn chặn các user không phải chủ sở hữu mở tệp bằng lời gọi hệ thống có kèm cờ O_CREAT (như các toán tử chuyển hướng > và >> của Bash) bên trong thư mục có bật Sticky Bit. Nếu mở tệp thuần túy không có O_CREAT, dữ liệu vẫn thay đổi được.
