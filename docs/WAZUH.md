# Wazuh SCA: cài đặt và nhập kết quả

Wazuh SCA (Security Configuration Assessment) là nguồn chấm CIS chính của secaudit: policy CIS Ubuntu Linux 24.04 LTS
v1.0.0 (279 check) trên các máy Linux và CIS Microsoft Windows 10 Enterprise v4.0.0 (424 check) trên ws-01. Cảnh báo của
Wazuh chỉ dùng để kích hoạt kiểm toán lại (điểm nhận của secaudit, cổng 8787). Không cài indexer hay dashboard.

Phiên bản: Wazuh 4.14.x (bản 4.14.7 tại thời điểm viết). Manager đặt trên tools-01 (10.10.10.50).

## Cách nhanh: một lệnh từ auditor-01

Sau khi chụp snapshot (bước 0), trên auditor-01:

```bash
sudo apt-get install -y sshpass
cd ~/secaudit && source .venv/bin/activate
bash lab/scripts/wazuh/setup_wazuh.sh          # hoặc --only ws-01,golden-01,web-01
```

Script hỏi mật khẩu tài khoản `vu` một lần rồi tự làm bước 1–4 qua SSH (cả ws-01 qua PowerShell), cuối cùng in trạng thái
SCA của từng agent. golden-01 tắt đăng nhập bằng mật khẩu: nếu báo lỗi ở máy này, cài tay theo bước 2. Các mục dưới đây là
cách làm tay và để tra cứu khi script báo lỗi.

---

## Bước 0. Chụp snapshot

Trong VMware, chụp snapshot `pre-wazuh` cho **tools-01, web-01, golden-01, db-01, jump-01, ws-01**.
Hỏng thì quay lại snapshot này, không gỡ tay.

## Bước 1. Manager trên tools-01 (khoảng 20 phút)

SSH vào tools-01. Tắt Greenbone để có RAM (báo cáo OpenVAS đã xuất XML, không cần nó chạy nữa):

```bash
docker stop $(docker ps -q --filter label=com.docker.compose.project=greenbone)
free -h          # nên còn trống >= 2 GB
```

Thêm kho Wazuh và cài **chỉ** `wazuh-manager`:

```bash
sudo apt-get install -y gnupg apt-transport-https curl
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --no-default-keyring \
  --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && sudo chmod 644 /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
  | sudo tee /etc/apt/sources.list.d/wazuh.list
sudo apt-get update
sudo apt-get -y install wazuh-manager
sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-manager
sudo ss -tlnp | grep -E ':(1514|1515|55000)\b'     # phải thấy cả ba cổng
```

Không cài filebeat, indexer, dashboard: kết quả SCA đọc thẳng qua API cổng 55000.

Nếu tools-01 bật ufw (`sudo ufw status`), mở đúng các cổng cần:

```bash
sudo ufw allow from 10.10.10.0/24 to any port 1514,1515 proto tcp   # agent gửi kết quả về
sudo ufw allow from 10.10.10.10 to any port 55000 proto tcp         # chỉ auditor-01 gọi API
```

Kiểm tra API **từ auditor-01** (tài khoản mặc định khi cài bằng gói là `wazuh` / `wazuh`):

```bash
curl -sk -u wazuh:wazuh -X POST "https://10.10.10.50:55000/security/user/authenticate?raw=true"; echo
```

Ra một chuỗi token dài là được.

## Bước 2. Agent trên 4 máy Linux (khoảng 5 phút mỗi máy)

Lần lượt SSH vào **web-01, golden-01, db-01, jump-01**. Thêm kho (giống bước 1, ba lệnh đầu đến `apt-get update`), rồi
cài agent. Thay `TEN` bằng tên máy:

```bash
sudo WAZUH_MANAGER="10.10.10.50" WAZUH_AGENT_NAME="TEN" apt-get -y install wazuh-agent
sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent
sudo sed -i "s/^deb /#deb /" /etc/apt/sources.list.d/wazuh.list && sudo apt-get update -qq   # tránh tự nâng cấp
```

golden-01 bật ufw nhưng chiều ra được phép mặc định, nên agent vẫn kết nối được về tools-01.

## Bước 3. Agent trên ws-01 (khoảng 10 phút)

PowerShell **chạy bằng Administrator** trên ws-01:

```powershell
$ProgressPreference = "SilentlyContinue"
Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.7-1.msi -OutFile $env:TEMP\wazuh-agent.msi
msiexec.exe /i $env:TEMP\wazuh-agent.msi /q WAZUH_MANAGER="10.10.10.50" WAZUH_AGENT_NAME="ws-01"
Start-Sleep 20; NET START Wazuh
```

Nếu link tải báo lỗi 404 thì phiên bản đã đổi: mở https://documentation.wazuh.com/current/installation-guide/packages-list.html
lấy tên file `.msi` mới nhất (phiên bản agent không được cao hơn manager).

## Bước 4. Kiểm tra trên tools-01

```bash
sudo /var/ossec/bin/agent_control -l     # 5 agent, trạng thái Active
```

SCA chạy lần đầu ngay khi agent khởi động và mất vài phút. Kiểm tra từ auditor-01:

```bash
TOKEN=$(curl -sk -u wazuh:wazuh -X POST "https://10.10.10.50:55000/security/user/authenticate?raw=true")
curl -sk -H "Authorization: Bearer $TOKEN" "https://10.10.10.50:55000/sca/001?pretty=true" | head -40
```

Phải thấy `policy_id` (vd `cis_ubuntu24-04`), `pass`, `fail`, `score`. Với ws-01 (thường là agent `005`) phải thấy policy
CIS cho Windows 10. **Nếu ws-01 không có policy nào**: chụp màn hình gửi lại, đó là trường hợp policy không nhận bản LTSC.

## Bước 5. Nhập vào secaudit

Lưu mật khẩu API giống cách lưu API key (không gõ ra màn hình, không dán vào chat):

```bash
read -rsp "Mật khẩu Wazuh API: " P; echo "$P" > ~/.config/secaudit/wazuh_api; unset P; chmod 600 ~/.config/secaudit/wazuh_api
secaudit import-wazuh $RUN --api https://10.10.10.50:55000 --user wazuh
```

Lệnh `run` tự gọi bước nhập sau mỗi lần thu thập; `import-wazuh` dùng khi chạy riêng. Lệnh lưu bản xuất gốc vào
`$RUN/sources/wazuh_raw.json` (để chạy lại không cần API), hiệu chỉnh check bằng luật kiểm chứng ngầm, gắn mức độ theo
`rules/cis_catalog.yaml` và ghi kết quả vào `results.json`.

## Ảnh hưởng tới thiết kế lab

- Thêm luồng **F9**: 5 máy đích → tools-01, cổng 1514/1515 (agent gửi kết quả về manager). Trước đây tools-01 không nhận
  kết nối nào từ máy đích; nay nó nhận, nhưng chỉ hai cổng này. Agent AI sẽ thấy luồng mới và có thể đánh giá rủi ro của
  nó (manager giữ quyền với mọi agent), đây là điểm thảo luận tốt trong báo cáo.
