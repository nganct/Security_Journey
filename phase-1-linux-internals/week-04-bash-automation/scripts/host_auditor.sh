#!/usr/bin/env bash
# ==============================================================================
# Tên công cụ: Linux Host Security Auditor (v1.0)
# Mục đích:    Rà soát quyền đặc biệt (SUID/SGID), cấu hình sai thư mục/tệp tin,
#              Linux Capabilities và tham số bảo mật nhân (sysctl).
# Tác giả:     Security Engineer Lab Tracker
# ==============================================================================

set -euo pipefail

# Bảng màu hiển thị trực quan trên Terminal
RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color


REPORT_FILE="/tmp/host_audit_$(hostname)_$(date +%Y%m%d_%H%M%S).log"

#Các thư mục hệ thống ảo cần loại trừ khỏi lệnh file để tránh treo hoặc báo giả
EXCLUDE_DIRS=(
        -path "/proc" -o
        -path "/sys" -o
        -path "/dev" -o
        -path "/run" -o
        -path "/snap"
)

log_header() {
    echo -e "\n${CYAN}=================================================================${NC}" | tee -a "$REPORT_FILE"
    echo -e "${CYAN}[+] $1${NC}" | tee -a "$REPORT_FILE"
    echo -e "${CYAN}=================================================================${NC}" | tee -a "$REPORT_FILE"
}

echo -e "${GREEN}[*] Bắt đầu kiểm toán bảo mật máy chủ : $(hostname) lúc $(date)${NC}" | tee "$REPORT_FILE"
echo -e "[*] User thực thi: $(whoami) (UID: $EUID)" | tee -a "$REPORT_FILE"

# ------------------------------------------------------------------------------
# MODULE 1: QUÉT TỆP TIN CÓ BIT SUID (4000) VÀ SGID (2000)
# Rủi ro: Kẻ tấn công lợi dụng các binary SUID cấu hình sai (GTFOBins) để leo thang lên root.
# ------------------------------------------------------------------------------
log_header "1. DANH SÁCH TỆP TIN BẬT BIT SUID (4000) / SGID (2000)"

find / \( "${EXCLUDE_DIRS[@]}" \) -prune -o -type f \( -perm -4000 -o -perm -2000 \) -exec ls -ld {} + 2>/dev/null || true | while read -r line; do
    # Đánh dấu cảnh báo đỏ nếu tệp SUID thuộc sở hữu của root
    if echo "$line" | grep -qE "^-..s.*root"; then
        echo -e "${RED}[HIGH-SUID]${NC} $line" | tee -a "$REPORT_FILE"
    else
        echo -e "${YELLOW}[INFO-SGID]${NC} $line" | tee -a "$REPORT_FILE"
    fi
done

# ------------------------------------------------------------------------------
# MODULE 2: THƯ MỤC WORLD-WRITABLE (777) NHƯNG THIẾU STICKY BIT (1000)
# Rủi ro: Bất kỳ user nào cũng có thể xóa hoặc tráo đổi tệp của người khác bên trong.
# ------------------------------------------------------------------------------
log_header "2. THƯ MỤC CHO PHÉP MỌI USER GHI NHƯNG THIẾU STICKY BIT"

WW_DIRS=$(find / \( "${EXCLUDE_DIRS[@]}" \) -prune -o -type d \( -perm -0002 -a ! -perm -1000 \) -ls 2>/dev/null || true)

if [ -z "$WW_DIRS" ]; then
    echo -e "${GREEN}[OK] Không phát hiện thư mục world-writable nào thiếu Sticky Bit.${NC}" | tee -a "$REPORT_FILE"
else
    echo -e "${RED}[CRITICAL] Phát hiện các thư mục nguy hiểm sau:${NC}" | tee -a "$REPORT_FILE"
    echo "$WW_DIRS" | tee -a "$REPORT_FILE"
fi


# ------------------------------------------------------------------------------
# MODULE 3: TỆP TIN WORLD-WRITABLE (CHO PHÉP MỌI NGƯỜI SỬA NỘI DUNG)
# Rủi ro: Bị tiêm mã độc hoặc làm hỏng cấu hình hệ thống.
# ------------------------------------------------------------------------------
log_header "3. TỆP TIN CHO PHÉP MỌI USER GHI (WORLD-WRITABLE FILES)"

WW_FILES=$(find / \( "${EXCLUDE_DIRS[@]}" \) -prune -o -type f -perm -0002 -ls 2>/dev/null || true)

if [ -z "$WW_FILES" ]; then
    echo -e "${GREEN}[OK] Không phát hiện tệp tin world-writable nào.${NC}" | tee -a "$REPORT_FILE"
else
    echo -e "${RED}[WARNING] Các tệp cho phép mọi user ghi:${NC}" | tee -a "$REPORT_FILE"
    echo "$WW_FILES" | tee -a "$REPORT_FILE"
fi

# ------------------------------------------------------------------------------
# MODULE 4: TỆP TIN / THƯ MỤC VÔ CHỦ (NOUSER / NOGROUP)
# Rủi ro: User cũ đã bị xóa nhưng UID vẫn còn trên ổ cứng; nếu tạo user mới trùng UID sẽ tự động chiếm quyền.
# ------------------------------------------------------------------------------
log_header "4. TỆP TIN KHÔNG CÓ CHỦ SỞ HỮU HỢP LỆ (ORPHANED FILES)"

ORPHAN_FILES=$(find / \( "${EXCLUDE_DIRS[@]}" \) -prune -o \( -nouser -o -nogroup \) -ls 2>/dev/null || true)

if [ -z "$ORPHAN_FILES" ]; then
    echo -e "${GREEN}[OK] Không phát hiện tệp tin vô chủ.${NC}" | tee -a "$REPORT_FILE"
else
    echo -e "${YELLOW}[WARNING] Phát hiện tệp tin vô chủ:${NC}" | tee -a "$REPORT_FILE"
    echo "$ORPHAN_FILES" | tee -a "$REPORT_FILE"
fi

# ------------------------------------------------------------------------------
# MODULE 5: KIỂM TRA LINUX FILE CAPABILITIES (THAY THẾ SUID HIỆN ĐẠI)
# Rủi ro: Các tệp được cấp CAP_SETUID hoặc CAP_NET_RAW có thể bị lợi dụng để chiếm quyền.
# ------------------------------------------------------------------------------
log_header "5. CÁC TỆP TIN ĐƯỢC CẤP LINUX CAPABILITIES"

if command -v getcap >/dev/null 2>&1; then
    getcap -r / 2>/dev/null | tee -a "$REPORT_FILE" || true
else
    echo -e "${YELLOW}[SKIP] Công cụ 'getcap' chưa được cài đặt trên hệ thống.${NC}" | tee -a "$REPORT_FILE"
fi


# ------------------------------------------------------------------------------
# MODULE 6: KIỂM TRA CÁC THAM SỐ BẢO MẬT NHÂN (KERNEL SYSCTL)
# ------------------------------------------------------------------------------
log_header "6. TRẠNG THÁI THAM SỐ BẢO MẬT NHÂN (SYSCTL HARDENING)"

check_sysctl() {
    local param=$1
    local expected=$2
    local current
    current=$(sysctl -n "$param" 2>/dev/null || echo "N/A")
    if [ "$current" == "$expected" ]; then
        echo -e "${GREEN}[PASS]${NC} $param = $current" | tee -a "$REPORT_FILE"
    else
        echo -e "${RED}[FAIL]${NC} $param = $current (Khuyến nghị: $expected)" | tee -a "$REPORT_FILE"
    fi
}

check_sysctl "fs.protected_regular" "2"
check_sysctl "fs.protected_fifos" "2"
check_sysctl "fs.suid_dumpable" "0"
check_sysctl "kernel.randomize_va_space" "2"

echo -e "\n${GREEN}[*] Hoàn tất kiểm toán! Báo cáo chi tiết đã được lưu tại: ${REPORT_FILE}${NC}"

