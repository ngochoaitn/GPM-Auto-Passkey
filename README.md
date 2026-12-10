# Virtual Authenticator (Auto Passkey)

Chrome extension đóng vai **virtual authenticator**: khi website yêu cầu passkey (WebAuthn), extension tự động tạo/ký và trả kết quả hợp lệ — **không cần đăng nhập, không cần bấm xác nhận**. Dùng cho testing/tự động hoá.

## Cơ chế
- `src/inject-main.js` (MAIN world, `document_start`): ghi đè `navigator.credentials.create/get` và `PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable / isConditionalMediationAvailable`.
- `src/bridge.js` (ISOLATED world): cầu nối `window.postMessage` ⇄ `chrome.runtime.sendMessage`.
- `src/background.js` (service worker): sinh keypair (ES256, fallback RS256), dựng `authenticatorData` / `attestationObject` (CBOR, attestation `none`), ký assertion (ECDSA→DER), lưu passkey vào `chrome.storage.local` theo `rpId`.
- `popup.html/js`: xem / xoá / export / import passkey đã lưu.

## Extension ID cố định
Manifest có sẵn field `key` nên **extension ID luôn cố định** trên mọi máy/profile:

```
gfeedhkfcmbeclindiikbhojldikdigb
```

URL trang automation (hardcode được cho Selenium):
```
chrome-extension://gfeedhkfcmbeclindiikbhojldikdigb/options.html
```

- Cố định ID **không** làm chung dữ liệu: `chrome.storage.local` gắn với `--user-data-dir`, mỗi profile GPMLogin là một dir riêng ⇒ passkey vẫn tách biệt.
- File `extension-private-key.pem` (ở thư mục gốc) chỉ cần khi **đóng gói .crx**; load unpacked không cần. Giữ kín, **loại khỏi gói khi phân phối**.

## Cài đặt (load unpacked)
1. Mở `chrome://extensions` (hoặc trong profile GPMLogin).
2. Bật **Developer mode**.
3. **Load unpacked** → chọn thư mục `d:\chrome-ext-webauthn`.
4. (Khuyến nghị) tắt/ẩn extension Proton Pass mẫu để tránh cả hai cùng chặn WebAuthn.

## Kiểm thử nhanh
- Vào https://webauthn.io → nhập username → **Register** (tạo passkey tự động) → **Authenticate** (đăng nhập tự động). Không có popup xác nhận nào.
- Bấm icon extension để xem passkey vừa lưu.

## Tách biệt theo profile
`chrome.storage.local` tự cô lập theo từng profile trình duyệt. Mỗi profile GPMLogin là một user-data-dir riêng ⇒ kho passkey tự động tách biệt, không cần cấu hình thêm. Dùng **Export/Import** trong popup nếu muốn sao chép passkey giữa các profile.

## Domain filter (chọn website nào được auto-pass)
Kết hợp từ **2 nguồn**, danh sách domain **gộp union**:
- `config/domains.json` — file bundled, anh em automation sửa trực tiếp rồi reload ext.
- Cấu hình trong **trang automation** (lưu `chrome.storage.local`).

`mode`:
- `off` — **áp dụng cho tất cả domain (mặc định)**.
- `allowlist` — chỉ auto-pass các domain trong danh sách.
- `blocklist` — auto-pass tất cả **trừ** danh sách.

Domain khớp cả subdomain: `example.com` khớp `example.com` và `*.example.com`. Khi domain không thuộc phạm vi, extension trả quyền lại cho WebAuthn gốc của trình duyệt (không can thiệp). `mode` lấy từ cấu hình UI nếu có, không thì lấy từ file.

## Trang automation (options)
Mở bằng nút **⚙ Trang automation** trong popup, hoặc `chrome://extensions` → Details → Extension options. Gồm:
- **Export/Import passkey qua ô text** (copy-paste, tiện Selenium: set `value` ô import rồi click nút, hoặc click export rồi đọc `value`).
- **Cấu hình domain filter**.
- **Bảng XPath** các element cần thao tác để copy nhanh (dạng `//*[@id='...']`).

Ví dụ Selenium (import passkey):
```python
driver.get(f"chrome-extension://{EXT_ID}/options.html")
driver.find_element(By.XPATH, "//*[@id='imp-passkeys']").send_keys(json_string)
driver.find_element(By.XPATH, "//*[@id='imp-passkeys-btn']").click()
```

## Giới hạn
- Attestation dùng `none`; site nào bắt buộc attestation phần cứng có thể từ chối.
- Hỗ trợ ES256 (mặc định) và RS256. Alg khác (EdDSA…) chưa hỗ trợ.
- `get()` chỉ trả về passkey đã được tạo trước đó cho đúng `rpId`; nếu chưa có sẽ báo `NotAllowedError` như authenticator thật.
- Không xử lý `excludeCredentials` (luôn cho tạo mới).
