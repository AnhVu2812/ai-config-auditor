# Kịch bản B: cùng lỗi, khác ngữ cảnh

> Dùng cho thực nghiệm độ ổn định suy luận ở phiên bản v1 (bộ 42 luật, trước khi CIS qua Wazuh SCA thành chuẩn chính).
> Giữ lại để tái lập số liệu mục 4.3 của báo cáo.

**Mục đích.** Chứng minh agent suy luận theo ngữ cảnh, đúng điều thầy yêu cầu ("khuyến nghị theo ngữ cảnh của từng hệ thống").
Dữ liệu kỹ thuật giữ nguyên như kịch bản A (cùng lần thu thập, cùng kết quả Lynis và OpenVAS, cùng 32 phát hiện của rule).
Chỉ đổi ba điểm ngữ cảnh:

| | Kịch bản A | Kịch bản B |
|---|---|---|
| web-01 | Website giới thiệu, dữ liệu public, criticality medium | **Cổng thanh toán**, dữ liệu thẻ (PCI DSS), criticality critical |
| db-01 | CSDL dữ liệu khách hàng (confidential), critical | **CSDL kiểm thử**, dữ liệu giả lập, criticality low |
| jump-01 | Nhận SSH từ internet (F5) | **Không mở ra internet** (bỏ F5), chỉ từ ws-01 (F7) |

**Đáp án viết trước khi chạy agent trên B.** Đáp án gồm `expected_chains.yaml` (chuỗi, thứ tự ưu tiên) và `expected_shift.yaml`
(hướng thay đổi rủi ro so với A).

## Quy tắc chấm (dùng để lập thứ tự ưu tiên)

Lần lượt so theo các tiêu chí, tiêu chí trước quan trọng hơn:
1. Lỗi nằm trên đường đi từ **internet** tới tài sản có dữ liệu nhạy cảm nhất.
2. Độ nhạy cảm và độ quan trọng của tài sản bị ảnh hưởng trực tiếp.
3. Có bằng chứng khai thác được (OpenVAS kiểm tra chủ động, CVSS cao, QoD cao) hơn là chỉ trái chuẩn.
4. Mức dễ khai thác (không cần xác thực > cần xác thực > cần truy cập cục bộ).

## Chạy

```
cp -r runs/<lần-audit> runs/<lần-audit>-B
secaudit -i lab/scenarios/b/assets.yaml assess runs/<lần-audit>-B
secaudit -i lab/scenarios/b/assets.yaml agent runs/<lần-audit>-B \
    --policy lab/scenarios/b/network_policy.yaml --chains lab/scenarios/b/expected_chains.yaml \
    --model claude-sonnet-5-5 --effort medium --tag b1
secaudit agent-compare runs/<lần-audit>/agent/claude-sonnet-5-5-a1 runs/<lần-audit>-B/agent/claude-sonnet-5-5-b1 \
    --expect lab/scenarios/b/expected_shift.yaml
```
