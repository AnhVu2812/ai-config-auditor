# Giao diện web

Chạy chung tiến trình với bot (`secaudit bot`), bật bằng `bot.web_bind` trong `config/secaudit.yaml`
(lab: `10.10.10.10:8080`). Dùng chung hàng đợi việc và trần chi phí với Telegram.

| Trang | Nội dung |
|---|---|
| Tổng quan | Điểm tuân thủ, phát hiện tầng 1 và sau đánh giá của agent, sơ đồ mạng tô màu theo rủi ro, chuỗi tấn công, tóm tắt, lộ trình, xu hướng điểm |
| Kiểm toán | Quét / Phân tích (Haiku, Sonnet) / Quét + phân tích; nhật ký trực tiếp từng bước của agent |
| Lần quét | Mọi lần quét, báo cáo tầng 1, `bao_cao.html`, nhật ký agent |
| Cảnh báo | Cảnh báo Wazuh đã nhận: kích hoạt hay bỏ qua (lý do), kết luận của agent về sự kiện |
| Thực nghiệm | So sánh kịch bản A/B, chỉ số các lần chạy agent, độ chính xác tầng 1 |

## Đăng nhập

- Mật khẩu admin: `~/.config/secaudit/web_password` (tự sinh ngẫu nhiên nếu chưa có; đổi bằng cách ghi file rồi
  `systemctl --user restart secaudit-bot`).
- Tài khoản chỉ xem (tuỳ chọn): ghi mật khẩu vào `~/.config/secaudit/web_viewer_password`; không có nút chạy việc,
  máy chủ trả 403 nếu cố gửi việc.
- Cookie phiên HttpOnly + SameSite=Strict, kiểm tra Origin cho mọi POST, chỉ phục vụ file `.html` trong `runs/`.

## Truy cập từ xa (Tailscale)

Chỉ auditor-01 tham gia tailnet, làm subnet router cho `10.10.10.0/24`; các máy đích **không** cài Tailscale
(để không thay đổi cấu hình đang được kiểm toán và không tạo đường đi ngoài `network_policy.yaml`).

```bash
# trên auditor-01 (đã làm 25/11)
sudo tailscale up --hostname=secaudit-lab --advertise-routes=10.10.10.0/24 --accept-dns=false
```

1. Duyệt route `10.10.10.0/24` trong admin console (Machines → secaudit-lab → Edit route settings).
2. Mời thành viên (Users → Invite). Thành viên bật "Use Tailscale subnets", mở `http://10.10.10.10:8080`.
3. Trên chính laptop chạy VMware: **không** bật "Use Tailscale subnets" (tránh đẩy traffic tới lab qua Tailscale).
