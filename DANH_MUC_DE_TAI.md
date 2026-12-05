# Danh mục 30 đề tài báo cáo cuối kỳ – An toàn Thông tin (31221010)

## Giả định cần xác nhận

Danh mục gồm 30 đề tài cho bài đánh giá cuối kỳ A3.1 (50%): "Đồ án tìm hiểu và mô phỏng một kỹ thuật liên quan đến an toàn thông tin", chấm theo khung RH3 (Đề cương An toan thong tin.docx, mục Đánh giá học phần và Rubric RH3). Các điểm sau cần thầy xác nhận trước khi giao cho sinh viên:

1. **Số nhóm và quy mô:** 30 đề tài, mỗi nhóm chọn một đề tài riêng, nhóm 5-7 sinh viên
2. **Môi trường và đạo đức:** nhóm tự chọn ngôn ngữ (gợi ý Python 3.10+ hoặc JavaScript/Node.js) và ghi rõ phiên bản. Mọi thử nghiệm tấn công chỉ thực hiện trên hệ thống, dữ liệu và mạng do nhóm tự dựng.

---

## Danh mục đề tài

Mỗi đề tài có một câu hỏi hoặc nhiệm vụ trọng tâm và 3 việc bắt buộc, khối lượng tương đương 3 tuần cho nhóm 3–5 sinh viên. Nhóm 5 người làm thêm phần mở rộng ghi trong ngoặc (+5).

### Nhóm 1. Mật mã khóa đối xứng

| Mã | Tên đề tài | Nội dung học phần / CLO | Câu hỏi hoặc nhiệm vụ trọng tâm | Phạm vi và công việc bắt buộc | Sản phẩm và minh chứng |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **ĐT01** | Phá mã cổ điển bằng phân tích tần suất | ĐC Ch.2 Mật mã cổ điển; Stamp Ch.2<br>CLO1, CLO4 | Cần bao nhiêu ký tự bản mã để tự động phá được thay thế đơn bảng và Vigenère? | Phạm vi: Caesar, thay thế đơn bảng, Vigenère trên văn bản tiếng Anh. (1) Cài đặt mã hóa/giải mã. (2) Cài đặt phá mã bằng tần suất, phương pháp Kasiski và chỉ số trùng hợp (IC). (3) Đo tỷ lệ phá thành công theo độ dài bản mã (100-2.000 ký tự). (+5) Áp dụng cho tiếng Việt không dấu. | Mã nguồn; bảng và biểu đồ tỷ lệ phá theo độ dài; bộ bản mã thử nghiệm để GV chạy lại. |
| **ĐT02** | Mô phỏng mật mã dòng A5/1 và RC4 | ĐC 3.2 Mật mã dòng; Stamp Ch.3<br>CLO1, CLO4 | Vì sao dùng lại keystream làm lộ bản rõ của mật mã dòng? | (1) Cài đặt A5/1 (3 thanh ghi, quy tắc majority) và RC4, hiển thị từng bước sinh keystream. (2) Kiểm tra đầu ra với bộ vector thử chuẩn của RC4. (3) Minh họa tấn công dùng lại keystream: từ C1, C2 khôi phục một phần bản rõ. | Mã nguồn có chế độ chạy từng bước; kết quả so khớp vector thử; kịch bản demo tấn công. |
| **ĐT03** | DES, mạng Feistel và hiệu ứng thác | ĐC 3.3 Mật mã khối; Stamp Ch.3<br>CLO1, CLO4 | Đổi 1 bit bản rõ hoặc khóa làm thay đổi bao nhiêu bit bản mã sau mỗi vòng DES? | (1) Cài đặt DES 16 vòng từ đầu, kiểm tra với một thư viện chuẩn. (2) Đo hiệu ứng thác (avalanche) theo từng vòng trên $\ge 1.000$ cặp đầu vào. (3) So sánh với AES về cấu trúc và độ dài khóa. | Mã nguồn; biểu đồ số bit thay đổi theo vòng; bảng so khớp với thư viện. |
| **ĐT04** | Chế độ hoạt động của mật mã khối: ECB, CBC, CTR | ĐC 3.3; Stamp Ch.3<br>CLO1, CLO4, CLO8 | Chế độ nào nên dùng khi mã hóa ảnh và tin nhắn, và dùng sai thì lộ gì? | Dùng AES từ thư viện có sẵn. (1) Mã hóa cùng một ảnh bitmap bằng ECB, CBC, CTR và so sánh hình ảnh. (2) Mô phỏng lỗi dùng lại IV/nonce và lỗi lan truyền khi hỏng 1 khối. (3) Đưa ra khuyến nghị chọn chế độ. | Ảnh trước/sau mã hóa; bảng so sánh lỗi lan truyền; mã nguồn. |
| **ĐT05** | Toàn vẹn dữ liệu với MAC và HMAC | ĐC 3.4 Toàn vẹn thông tin; Stamp Ch.3, Ch.5<br>CLO1, CLO4 | Vì sao H(khóa \|\| thông điệp) không an toàn trong khi HMAC thì an toàn? | (1) Cài đặt CBC-MAC và HMAC-SHA256, kiểm tra với vector thử RFC 4231. (2) Tái hiện tấn công mở rộng độ dài (length extension) trên $H(k \parallel m)$ bằng công cụ có sẵn. (3) Demo một API nhận yêu cầu có MAC và từ chối yêu cầu bị sửa. | Mã nguồn; kết quả khớp RFC 4231; log hoặc video demo tấn công và phòng thủ. |
| **ĐT06** | Ứng dụng mã hóa tệp cá nhân bằng mật khẩu | ĐC Ch.3; Stamp Ch.3, Ch.7<br>CLO4, CLO8 | Thiết kế công cụ mã hóa tệp sao cho mất tệp mã hóa vẫn không lộ nội dung và phát hiện được tệp bị sửa. | (1) Dẫn xuất khóa từ mật khẩu bằng PBKDF2 hoặc Argon2, có salt. (2) Mã hóa bằng AES-GCM, định nghĩa định dạng tệp (salt, nonce, tag). (3) Kiểm thử: sai mật khẩu, sửa 1 byte, tệp lớn $\ge 100$ MB. | Ứng dụng chạy được; đặc tả định dạng tệp; bảng ca kiểm thử và kết quả. |

### Nhóm 2. Mật mã khóa công khai, chữ ký số và PKI

| Mã | Tên đề tài | Nội dung học phần / CLO | Câu hỏi hoặc nhiệm vụ trọng tâm | Phạm vi và công việc bắt buộc | Sản phẩm và minh chứng |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **ĐT07** | Hệ mật mã Knapsack (Merkle-Hellman) và điểm yếu | ĐC 4.2 Knapsack; Stamp Ch.4<br>CLO1, CLO4 | Vì sao một bài toán NP-đầy đủ vẫn không đảm bảo hệ Knapsack an toàn? | (1) Cài đặt sinh khóa, mã hóa, giải mã với dãy siêu tăng. (2) Đo thời gian vét cạn theo số phần tử $n=16-32$. (3) Trình bày và demo tấn công dùng thuật toán LLL từ thư viện có sẵn (SageMath hoặc fpylll) với tham số nhỏ. | Mã nguồn; biểu đồ thời gian theo $n$; log phá khóa thành công. |
| **ĐT08** | Cài đặt RSA từ đầu và các tấn công RSA "sách giáo khoa" | ĐC 4.3 RSA; Stamp Ch.4<br>CLO1, CLO4 | Những cách dùng RSA nào bị phá dù thuật toán đúng? | (1) Cài đặt sinh số nguyên tố Miller-Rabin, Euclid mở rộng, bình phương và nhân (square-and-multiply). (2) Tái hiện 3 tấn công: mũ $e = 3$ nhỏ, dùng chung modulus, phân tích thừa số khóa ngắn. (3) Đo thời gian phân tích thừa số theo độ dài khóa 32-128 bit. | Mã nguồn; demo 3 tấn công; biểu đồ thời gian theo độ dài khóa. |
| **ĐT09** | Trao đổi khóa Diffie-Hellman và tấn công người ở giữa | ĐC 4.4 Diffie-Hellman; Stamp Ch.4<br>CLO1, CLO2, CLO4 | Làm sao Diffie-Hellman chống được tấn công MITM? | (1) Mô phỏng 3 tiến trình Alice, Bob, Trudy trao đổi qua socket. (2) Trudy thực hiện MITM và đọc được tin nhắn. (3) Khắc phục bằng cách ký tham số DH, chứng minh MITM bị phát hiện. | Mã nguồn; ba log kịch bản (bình thường, bị MITM, đã khắc phục); sơ đồ tuần tự thông điệp. |
| **ĐT10** | Mật mã đường cong Elliptic: ECDH và so sánh với RSA | ĐC 4.5 ECC; Stamp Ch.4<br>CLO1, CLO4 | Với cùng mức an toàn, ECC nhanh và gọn hơn RSA bao nhiêu? | (1) Cài đặt phép cộng điểm và nhân vô hướng trên đường cong trên trường nhỏ, vẽ tập điểm. (2) Thực hiện ECDH bằng cài đặt riêng và bằng thư viện. (3) Đo thời gian sinh khóa, ký, kích thước khóa giữa RSA-3072 và P-256. | Mã nguồn; hình tập điểm; bảng đo hiệu năng kèm cấu hình máy. |
| **ĐT11** | Chữ ký số cho văn bản và lỗi tái dùng nonce trong ECDSA | ĐC 4.6-4.7; Stamp Ch.4, Ch.5<br>CLO1, CLO4, CLO5 | Chữ ký số đảm bảo gì, và một lỗi sinh nonce làm lộ khóa bí mật ra sao? | (1) Xây dựng công cụ ký và xác minh tệp (RSA-PSS hoặc ECDSA) từ thư viện. (2) Kiểm thử: sửa tệp, đổi khóa công khai. (3) Tái hiện việc khôi phục khóa bí mật từ hai chữ ký dùng cùng nonce. | Công cụ chạy được; bảng ca kiểm thử; demo khôi phục khóa kèm lời giải toán học. |
| **ĐT12** | Xây dựng PKI thu nhỏ và triển khai HTTPS nội bộ | ĐC 4.8 Cơ sở hạ tầng khóa công khai; Stamp Ch.4, Ch.10<br>CLO2, CLO5 | Trình duyệt kiểm tra chuỗi chứng chỉ ra sao, và thu hồi chứng chỉ có tác dụng khi nào? | Dùng OpenSSL hoặc step-ca. (1) Dựng CA gốc, CA trung gian, cấp chứng chỉ X.509 cho máy chủ web. (2) Cấu hình HTTPS và kiểm tra trên trình duyệt. (3) Thu hồi chứng chỉ bằng CRL hoặc OCSP và kiểm chứng kết quả. | Tệp cấu hình và lệnh; ảnh chụp chuỗi chứng chỉ; video demo truy cập trước và sau khi thu hồi. |
| **ĐT13** | Ứng dụng chat mã hóa đầu cuối | ĐC 4.4, 4.7; Stamp Ch.4, Ch.10<br>CLO2, CLO4, CLO5 | Máy chủ chuyển tiếp tin nhắn có đọc được nội dung không, khi nào không? | (1) Trao đổi khóa ECDH, xác thực khóa công khai bằng chữ ký hoặc so vân tay khóa. (2) Mã hóa tin nhắn bằng AES-GCM qua máy chủ trung gian. (3) Bắt gói bằng Wireshark chứng minh máy chủ chỉ thấy bản mã. (+5) Chống phát lại tin nhắn. | Ứng dụng chạy được; tệp `.pcap`; sơ đồ giao thức; phân tích mối đe dọa còn lại. |

### Nhóm 3. Xác thực

| Mã | Tên đề tài | Nội dung học phần / CLO | Câu hỏi hoặc nhiệm vụ trọng tâm | Phạm vi và công việc bắt buộc | Sản phẩm và minh chứng |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **ĐT14** | Lưu trữ mật khẩu an toàn: hash, salt và hàm băm chậm | ĐC 5.3 Mật khẩu; Stamp Ch.7<br>CLO1, CLO4, CLO8 | Nếu cơ sở dữ liệu mật khẩu bị lộ, mỗi cách lưu trữ cầm cự được bao lâu? | Trên tập 1.000 tài khoản do nhóm tự tạo. (1) Lưu theo 4 cách: bản rõ, SHA-256, SHA-256 có salt, bcrypt hoặc Argon2. (2) Bẻ bằng từ điển và luật biến đổi với Hashcat hoặc John the Ripper. (3) So sánh số mật khẩu bị bẻ và thời gian theo từng cách. | Script tạo dữ liệu; lệnh và log bẻ; bảng so sánh; khuyến nghị cấu hình. |
| **ĐT15** | Độ mạnh mật khẩu và chính sách mật khẩu | ĐC 5.3; Stamp Ch.7<br>CLO1, CLO8 | Chính sách "8 ký tự, có hoa, số, ký hiệu" có thực sự tạo ra mật khẩu khó đoán không? | (1) Tính entropy lý thuyết cho các chính sách khác nhau. (2) Phân tích thống kê một danh sách mật khẩu công khai dùng cho nghiên cứu (ví dụ trong SecLists): độ dài, mẫu, tỷ lệ đáp ứng chính sách. (3) Viết công cụ kiểm tra mật khẩu (dùng zxcvbn hoặc tương đương) và đề xuất chính sách cho trường. | Notebook phân tích có biểu đồ; công cụ kiểm tra; văn bản chính sách đề xuất có lập luận. |
| **ĐT16** | Xác thực hai yếu tố bằng TOTP | ĐC 5.5 Xác thực hai yếu tố; Stamp Ch.7<br>CLO4, CLO5 | Mã OTP 6 số chống được những tấn công nào và không chống được tấn công nào? | (1) Cài đặt TOTP theo RFC 6238 từ HMAC, kiểm tra với vector thử của RFC. (2) Tích hợp vào trang đăng nhập, đăng ký bằng mã QR với ứng dụng xác thực trên điện thoại. (3) Phân tích và demo trong lab: tấn công dò mã, giới hạn số lần thử, lệch đồng hồ. | Trang web chạy được; kết quả khớp vector RFC; bảng mối đe dọa và biện pháp. |
| **ĐT17** | Đánh giá hệ thống xác thực sinh trắc học | ĐC 5.4 Sinh trắc học; Stamp Ch.7<br>CLO1, CLO4 | Chọn ngưỡng khớp thế nào để cân bằng tỷ lệ chấp nhận sai (FAR) và từ chối sai (FRR)? | Dùng thư viện nhận dạng khuôn mặt có sẵn và bộ dữ liệu công khai (ví dụ LFW); không thu ảnh người khác khi chưa có đồng ý. (1) Xây dựng quy trình đăng ký và xác minh. (2) Tính FAR, FRR theo ngưỡng, vẽ đường cong và xác định EER. (3) Thử tấn công giả mạo bằng ảnh in hoặc ảnh trên màn hình (khuôn mặt thành viên nhóm). | Mã nguồn; đường cong FAR/FRR; bảng kết quả tấn công giả mạo. |
| **ĐT18** | Đăng nhập một lần (SSO) với OpenID Connect và an toàn cookie | ĐC 5.6 Đăng nhập một lần và Cookie web; Stamp Ch.7<br>CLO2, CLO5 | Một lần đăng nhập dùng được cho nhiều ứng dụng bằng cách nào, và cookie phiên bị đánh cắp thì sao? | (1) Dựng Keycloak làm nhà cung cấp danh tính cho 2 ứng dụng web. (2) Bắt và giải thích luồng Authorization Code, nội dung ID token (JWT). (3) Demo rủi ro cookie thiếu HttpOnly, Secure, SameSite và cách cấu hình đúng. | Docker Compose hoặc hướng dẫn dựng lại; sơ đồ luồng; ảnh chụp DevTools trước/sau. |
| **ĐT19** | Giao thức xác thực thử thách-phản hồi và tấn công phát lại | ĐC 5.2 Các phương pháp xác thực; Stamp Ch.9, Ch.10<br>CLO1, CLO4 | Nonce và dấu thời gian ngăn tấn công phát lại như thế nào? | (1) Cài đặt 3 phiên bản giao thức: gửi mật khẩu, gửi băm mật khẩu, thử thách phản hồi dùng nonce. (2) Trên mỗi phiên bản, thử nghe lén và phát lại. (3) Mô tả và mô phỏng đơn giản luồng vé của Kerberos. | Mã nguồn; bảng kết quả tấn công trên 3 phiên bản; sơ đồ tuần tự. |

### Nhóm 4. Authorization

| Mã | Tên đề tài | Nội dung học phần / CLO | Câu hỏi hoặc nhiệm vụ trọng tâm | Phạm vi và công việc bắt buộc | Sản phẩm và minh chứng |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **ĐT20** | Ma trận kiểm soát truy cập: ACL và Capabilities | ĐC 6.3 Ma trận kiểm soát truy cập; Stamp Ch.8<br>CLO1, CLO8 | Khi nào nên lưu quyền theo đối tượng (ACL) và khi nào theo chủ thể (Capabilities)? | (1) Cài đặt bộ kiểm tra quyền theo hai cách trên cùng một ma trận $\ge 20$ chủ thể $\times 50$ đối tượng. (2) So sánh thao tác cấp, thu hồi, ủy quyền. (3) Mô phỏng tình huống "confused deputy" và cách Capabilities xử lý. | Mã nguồn; bảng so sánh có số liệu; demo confused deputy. |
| **ĐT21** | Phân quyền RBAC cho ứng dụng quản lý điểm | ĐC 6.1-6.3; Stamp Ch.8<br>CLO4, CLO8 | Thiết kế phân quyền sao cho sinh viên không xem được điểm của người khác và giảng viên chỉ sửa điểm lớp mình. | (1) Thiết kế vai trò, quyền, ràng buộc cho 4 vai trò (quản trị, giảng viên, cố vân, sinh viên). (2) Cài đặt trong ứng dụng web nhỏ. (3) Kiểm thử lỗi phân quyền (IDOR, leo thang quyền) bằng Burp Suite hoặc OWASP ZAP, sửa và kiểm tra lại. | Sơ đồ vai trò quyền; ứng dụng; bảng ca kiểm thử trước/sau khi sửa. |
| **ĐT22** | Mô hình bảo mật đa cấp Bell-LaPadula và Biba | ĐC 6.4 Mô hình bảo mật đa cấp; Stamp Ch.8<br>CLO1, CLO8 | Một hệ thống vừa cần bí mật vừa cần toàn vẹn thì quy tắc BLP và Biba xung đột ở đâu? | (1) Xây dựng bộ mô phỏng cấp độ và nhãn, kiểm tra quy tắc "không đọc lên, không ghi xuống" và quy tắc Biba. (2) Chạy kịch bản $\ge 30$ yêu cầu, giải thích từng quyết định. (3) Mô phỏng một kênh ngầm (covert channel) lách BLP. | Mã nguồn; bảng kịch bản và quyết định; demo kênh ngầm. |
| **ĐT23** | Xây dựng và thử phá CAPTCHA văn bản | ĐC 6.5 CAPTCHA; Stamp Ch.8<br>CLO1, CLO8 | CAPTCHA văn bản còn phân biệt được người với máy không? | Chỉ thử trên CAPTCHA do nhóm tự sinh. (1) Sinh CAPTCHA với 3 mức nhiễu. (2) Phá bằng OCR (Tesseract) và một mô hình CNN đơn giản. (3) Khảo sát $\ge 10$ người giải thử, so sánh tỷ lệ đúng và thời gian giữa người và máy. | Mã nguồn sinh và phá; bảng tỷ lệ phá theo mức nhiễu; dữ liệu khảo sát ẩn danh. |
| **ĐT24** | Cấu hình tường lửa cho mạng mô phỏng | ĐC 6.6 Firewalls; Stamp Ch.8<br>CLO4, CLO8 | Bộ luật tường lửa nào thực thi đúng chính sách truy cập của một mạng có vùng DMZ? | Dùng máy ảo hoặc GNS3, iptables/nftables hoặc pfSense. (1) Thiết kế mạng 3 vùng (LAN, DMZ, Internet) và chính sách bằng lời. (2) Viết luật lọc gói có trạng thái. (3) Kiểm chứng từng dòng chính sách bằng nmap và log. | Sơ đồ mạng; tệp luật; bảng đối chiếu chính sách – luật – kết quả quét. |
| **ĐT25** | Phát hiện xâm nhập bằng Snort/Suricata | ĐC 6.7 Hệ thống phát hiện xâm nhập; Stamp Ch.8<br>CLO1, CLO8 | IDS dựa trên chữ ký phát hiện được gì và bỏ sót gì so với IDS dựa trên bất thường? | Trong mạng lab. (1) Triển khai Snort hoặc Suricata. (2) Viết 5 luật riêng (quét cổng, dò mật khẩu SSH, truy vấn DNS bất thường...) và đo tỷ lệ phát hiện, báo động sai. (3) Thử một kỹ thuật né tránh và đề xuất cách bổ sung phát hiện bất thường. | Tệp luật; tệp `.pcap` tấn công; log cảnh báo; bảng tỷ lệ phát hiện. |

### Nhóm 5. Công nghệ Blockchain

| Mã | Tên đề tài | Nội dung học phần / CLO | Câu hỏi hoặc nhiệm vụ trọng tâm | Phạm vi và công việc bắt buộc | Sản phẩm và minh chứng |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **ĐT26** | Xây dựng blockchain thu nhỏ với Proof-of-Work | ĐC 7.2 Công nghệ Blockchain; TL chính 3<br>CLO3, CLO6 | Vì sao sửa một khối cũ trong chuỗi lại tốn kém? | (1) Cài đặt khối, liên kết băm, cây Merkle, PoW có độ khó điều chỉnh. (2) Đo thời gian đào theo độ khó. (3) Demo sửa một giao dịch cũ: chuỗi bị phát hiện sai và chi phí đào lại. (+5) Đồng bộ giữa 3 nút qua mạng. | Mã nguồn; biểu đồ thời gian theo độ khó; video demo giả mạo bị phát hiện. |
| **ĐT27** | Giao dịch Bitcoin: ví, chữ ký và UTXO | ĐC 7.3 Ứng dụng tiền điện tử Bitcoin; TL chính 3<br>CLO3, CLO6 | Một giao dịch Bitcoin chứng minh quyền sở hữu và chống chi tiêu kép bằng cách nào? | Dùng Bitcoin Core ở chế độ regtest (mạng riêng, không dùng tiền thật). (1) Tạo ví, địa chỉ, đào khối, gửi giao dịch. (2) Giải mã một giao dịch thô: đầu vào, đầu ra, script, chữ ký ECDSA. (3) Thử chi tiêu kép và giải thích kết quả. | Script lệnh; giao dịch đã giải mã có chú thích; log thử chi tiêu kép. |
| **ĐT28** | Hợp đồng thông minh xác thực văn bằng | ĐC 7.3 Các ứng dụng khác; TL chính 3<br>CLO4, CLO6 | Nhà tuyển dụng kiểm tra một văn bằng là thật mà không cần hỏi trường bằng cách nào? | Dùng Solidity và Hardhat (mạng cục bộ hoặc testnet). (1) Hợp đồng lưu mã băm văn bằng, chỉ địa chỉ của trường được cấp và thu hồi. (2) Giao diện web tra cứu bằng tệp PDF. (3) Viết kiểm thử tự động, phân tích dữ liệu cá nhân nào không được đưa lên chuỗi. | Mã hợp đồng và kiểm thử (báo cáo pass/fail); ứng dụng demo; phân tích quyền riêng tư. |
| **ĐT29** | Cơ chế đồng thuận PoW, PoS và tấn công 51% | ĐC 7.2; TL chính 3<br>CLO3, CLO6 | Kẻ tấn công cần bao nhiêu phần trăm sức mạnh để viết lại $k$ blocks gần nhất với xác suất đáng kể? | (1) Mô phỏng mạng nhiều nút chạy PoW và PoS đơn giản. (2) Chạy tấn công với tỷ lệ sức mạnh 10-60%, đo xác suất thành công theo số xác nhận $k$. (3) So sánh với công thức xác suất trong bài báo Bitcoin của Nakamoto. | Mã nguồn; biểu đồ xác suất mô phỏng và lý thuyết; bảng so sánh PoW-PoS. |
| **ĐT30** | Lỗ hổng hợp đồng thông minh: reentrancy và kiểm soát truy cập | ĐC 7.3; TL chính 3<br>CLO6, CLO8 | Một hợp đồng giữ tiền bị rút cạn do lỗi lập trình nào, và sửa ra sao? | Trên mạng Hardhat cục bộ. (1) Viết hợp đồng ví có lỗi reentrancy và lỗi thiếu kiểm tra quyền, viết hợp đồng tấn công. (2) Sửa bằng mẫu checks-effects-interactions, khóa chống reentrancy, kiểm tra chủ sở hữu. (3) Quét bằng Slither và liên hệ một sự cố thực tế đã công bố (ví dụ The DAO). | Mã hợp đồng trước/sau; log tấn công; báo cáo Slither; nguồn tham khảo về sự cố. |

---

## Yêu cầu báo cáo chung

Mỗi nhóm nộp một tệp `NhomXX_DTyy.zip` ($XX = \text{số nhóm}$, $yy = \text{mã đề tài}$, ví dụ `Nhom07_DT12.zip`) vào cuối tuần thứ 3, sau đó thuyết trình trực tiếp. Hạn nộp cụ thể và kênh nộp: **Ngày thi cuối kỳ**

### Cấu trúc tệp nộp

* `src/`: mã nguồn. Đề tài lập trình có `main.py` chạy được bằng lệnh `python main.py`. Đề tài chủ yếu là triển khai và cấu hình (ĐT12, ĐT18, ĐT24, ĐT25, ĐT27) nộp `run.sh` hoặc `docker-compose.yml` để dựng lại môi trường bằng một lệnh. Đề tài Solidity (ĐT28, ĐT30) dùng dự án Hardhat, chạy kiểm thử bằng `npx hardhat test`.
* `config/`: tệp cấu hình (luật tường lửa, luật IDS, cấu hình CA, máy chủ web...) nếu đề tài có.
* `tests/`: kịch bản kiểm thử và vector thử (test vector) dùng để so khớp, ghi nguồn vector (RFC, NIST hoặc thư viện chuẩn).
* `data/`: dữ liệu mẫu do nhóm tạo hoặc thu thập, ghi nguồn nếu có. Không chứa mật khẩu thật, dữ liệu cá nhân hoặc ảnh người ngoài nhóm.
* `evidence/`: minh chứng riêng của đề tài theo cột "Sản phẩm và minh chứng": log, tệp `.pcap`, ảnh chụp, biểu đồ, kết quả đo.
* `README.txt`: hệ điều hành, phiên bản Python hoặc Node.js, thư viện và phiên bản (hoặc `requirements.txt`), cách chạy, các tệp đầu vào và đầu ra, cách tái hiện từng kết quả trong báo cáo.
* `BaoCao.pdf` và `Slide.pdf` (hoặc `.pptx`).
* `video_demo.mp4` (tối đa 5 phút) hoặc đường dẫn trong README nếu tệp quá lớn.

Khóa bí mật, mật khẩu và chứng chỉ trong bài nộp chỉ được là khóa thử nghiệm sinh riêng cho đề tài, đặt trong `data/demo_keys/` và ghi rõ "chỉ dùng để demo". Không viết cứng (hard-code) khóa trong mã nguồn.

### Cấu trúc báo cáo viết (10–20 trang, không tính phụ lục)

1. **Bìa:** tên học phần, tên đề tài, mã đề tài, danh sách thành viên, mã sinh viên.
2. **Giới thiệu bài toán:** câu hỏi hoặc nhiệm vụ trọng tâm, phạm vi, giả định, môi trường thử nghiệm (lab).
3. **Cơ sở lý thuyết và mô hình mối đe dọa:** thuật toán, giao thức hoặc mô hình liên quan, có công thức và một ví dụ tính tay với tham số nhỏ. Mô hình mối đe dọa (threat model) nêu: tài sản cần bảo vệ, mục tiêu an toàn (bí mật, toàn vẹn, sẵn sàng, xác thực), kẻ tấn công biết gì và làm được gì.
4. **Thiết kế:** sơ đồ thành phần hoặc sơ đồ mạng; sơ đồ tuần tự thông điệp (với đề tài giao thức); định dạng dữ liệu, tệp hoặc thông điệp (vị trí khóa, salt, nonce, IV, tag, chữ ký, chứng chỉ); lưu đồ hoặc mã giả của 2–3 thuật toán chính.
5. **Cài đặt và cấu hình:** giải thích các đoạn mã hoặc cấu hình quan trọng (không chép toàn bộ). Ghi rõ phần nào nhóm tự cài đặt để học và phần nào dùng thư viện mật mã (tên, phiên bản). Giải thích cách sinh số ngẫu nhiên, khóa và nonce.
6. **Kiểm thử, tấn công thử và kết quả:** bảng $\ge 10$ trường hợp kiểm thử gồm: trường hợp chuẩn so với vector thử hoặc thư viện chuẩn; trường hợp biên và lỗi (sai khóa, sai mật khẩu, sửa 1 byte dữ liệu, đầu vào rỗng hoặc quá lớn); ít nhất một kịch bản tấn công với kết quả trước và sau khi phòng thủ. Kèm ảnh chụp màn hình, số liệu đo và minh chứng riêng của đề tài.
7. **Đánh giá:** trả lời câu hỏi trọng tâm bằng số liệu của nhóm; điểm đã làm được, hạn chế, rủi ro an toàn còn lại, hướng mở rộng.
8. **Phân công và đóng góp** (mục bắt buộc, xem bên dưới).
9. **Tài liệu tham khảo:** giáo trình, RFC, chuẩn NIST, tài liệu công cụ, trình bày theo một chuẩn (IEEE hoặc APA). Ghi rõ nếu có dùng công cụ AI và dùng cho phần nào.

### Thuyết trình (10 phút trình bày + 5 phút vấn đáp)

* Trình bày bài toán, mô hình mối đe dọa, thiết kế và kết quả chính. Demo trực tiếp các chức năng chính và ít nhất một kịch bản tấn công–phòng thủ trong lab. Video demo chỉ dùng khi lỗi môi trường, và GV ghi nhận là demo không trực tiếp.
* Mọi thành viên đều tham gia trình bày.
* Khi vấn đáp, GV chỉ định từng thành viên làm một trong các việc: giải thích hoặc sửa nhanh một đoạn mã hay cấu hình do chính họ viết; đổi một tham số (khóa, độ khó, ngưỡng, luật) rồi chạy lại và giải thích kết quả; tính tay một bước nhỏ của thuật toán trong đề tài.

### Ghi nhận phần việc của từng thành viên

* **Bảng phân công:** thành viên | công việc | tệp/hàm/lớp/tệp cấu hình phụ trách | tỷ lệ đóng góp (%), có chữ ký xác nhận của cả nhóm.
* **Nhật ký làm việc theo tuần** (3 mục, mỗi mục 3–5 dòng) hoặc lịch sử commit Git nếu nhóm dùng Git (khuyến khích).
* Ghi tên tác giả ở đầu mỗi tệp mã hoặc tệp cấu hình, hoặc trong docstring của lớp, hàm chính.
* **Phiếu đánh giá đồng đẳng:** mỗi thành viên chấm kín các bạn còn lại theo thang 1-5, nộp riêng cho GV.

### Đạo đức và an toàn khi thực nghiệm

* Mọi thử nghiệm tấn công (bẻ mật khẩu, quét cổng, MITM, phá CAPTCHA, khai thác hợp đồng thông minh...) chỉ thực hiện trên máy, mạng và dữ liệu do nhóm tự dựng.
* Không quét hoặc tấn công mạng của trường, dịch vụ công cộng hay tài khoản của người khác. Đề tài Blockchain chỉ dùng regtest, mạng cục bộ hoặc testnet, không dùng tiền thật.
* Dữ liệu có yếu tố con người (khảo sát, ảnh khuôn mặt) phải có sự đồng ý và được ẩn danh trước khi đưa vào báo cáo.
* Vi phạm các quy định trên: đề tài nhận 0 điểm và xử lý theo quy chế của trường.

---

## Rubric chung (thang 10)

Tiêu chí 1–6 (9 điểm) chấm chung cho nhóm; tiêu chí 7 (1 điểm) chấm riêng từng sinh viên. Rubric giữ tỷ trọng 3 mức của RH3 trong đề cương: Mức 1 "Trình bày được bài toán" $(3,0) = \text{tiêu chí } 2+5$; Mức 2 "Xây dựng được hệ thống" $(3,0) = \text{tiêu chí } 3+4+6$; Mức 3 "Xây dựng được chương trình mô phỏng" $(4,0) = \text{tiêu chí } 1+7$. Mã CLO theo cách đánh số ở phần Giả định.

| # | Tiêu chí (CLO) | Điểm tối đa | Đạt tốt (80–100% điểm) | Đạt (50–79% điểm) | Chưa đạt (< 50% điểm) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **1** | **Kết quả chương trình hoặc triển khai**<br>(CLO4, CLO5 hoặc CLO6 theo đề tài) | 3,0 | Chạy hoặc dựng lại được bằng một lệnh theo README; đủ 3 công việc bắt buộc; kết quả khớp vector thử, thư viện chuẩn hoặc ví dụ tính tay; số liệu trả lời được câu hỏi trọng tâm | Chạy được, thiếu 1 công việc hoặc có sai sót nhỏ; cần GV sửa môi trường mới chạy | Không chạy được, thiếu từ 2 công việc, hoặc kết quả sai so với vector thử |
| **2** | **Cơ sở lý thuyết và mô hình mối đe dọa**<br>(CLO1, CLO2 hoặc CLO3) | 1,5 | Giải thích đúng thuật toán hoặc giao thức, có ví dụ tính tay; mô hình mối đe dọa nêu rõ tài sản, mục tiêu an toàn và khả năng kẻ tấn công; sơ đồ thiết kế khớp mã | Trình bày đúng nhưng chủ yếu mô tả; mô hình mối đe dọa chung chung | Sai khái niệm hoặc không có mô hình mối đe dọa |
| **3** | **Chất lượng mã, cấu hình và thực hành an toàn**<br>(CLO4, CLO8) | 1,0 | Đặt tên rõ, chia hàm hợp lý, có docstring; sinh khóa, nonce bằng nguồn ngẫu nhiên an toàn (ví dụ `secrets`, `os.urandom`, không dùng `random`); không viết cứng khóa; `try/except` đúng chỗ, nhập sai không làm dừng chương trình và thông báo lỗi không lộ thông tin nhạy cảm | Mã đọc được, còn 1-2 lỗi thực hành an toàn hoặc xử lý lỗi chưa đủ | Khóa viết cứng trong mã, dùng nguồn ngẫu nhiên không an toàn cho khóa, mã lặp nhiều, chương trình dừng khi nhập sai |
| **4** | **Kiểm thử, tấn công thử và minh chứng**<br>(CLO8) | 1,0 | 10 trường hợp gồm chuẩn, biên và lỗi; ít nhất một kịch bản tấn công có kết quả trước/sau phòng thủ; đủ minh chứng riêng của đề tài trong `evidence/` | Thiếu trường hợp biên, thiếu kịch bản tấn công hoặc thiếu một phần minh chứng | Không có bảng kiểm thử hoặc minh chứng không kiểm tra được |
| **5** | **Báo cáo viết**<br>(CLO7) | 1,5 | Đủ 9 mục, lập luận rõ, sơ đồ đúng, thuật ngữ nhất quán; trích dẫn và khai báo dùng AI trung thực | Thiếu 1–2 mục hoặc phần thiết kế, đánh giá sơ sài | Thiếu nhiều mục hoặc sao chép không ghi nguồn |
| **6** | **Thuyết trình và demo**<br>(CLO7, CLO9) | 1,0 | Đúng giờ; demo trực tiếp thành công cả chức năng chính và kịch bản tấn công–phòng thủ; mọi thành viên trình bày | Demo lỗi nhỏ, phải dùng video thay demo trực tiếp, hoặc vượt giờ | Không demo được |
| **7** | **Đóng góp cá nhân và vấn đáp chấm từng sinh viên**<br>(CLO9) | 1,0 | Phần việc rõ trong bảng phân công, nhật ký hoặc commit; giải thích đúng mã hoặc cấu hình mình viết; làm được yêu cầu đổi tham số hoặc tính tay của GV | Có đóng góp nhưng giải thích chưa đầy đủ | Không xác định được phần việc hoặc không giải thích được mã |
| | **Tổng** | **10,0** | | | |

* **CLO của tiêu chí 1 theo nhóm đề tài:** Nhóm 1 và Nhóm 4 $\rightarrow$ CLO4; Nhóm 2 và Nhóm 3 $\rightarrow$ CLO4 hoặc CLO5 (đề tài xây dựng ứng dụng chứng thực số hoặc truyền dữ liệu an toàn); Nhóm 5 $\rightarrow$ CLO6.
* **CLO của tiêu chí 2:** Nhóm 1, 3, 4 $\rightarrow$ CLO1; Nhóm 2 $\rightarrow$ CLO1, CLO2; Nhóm 5 $\rightarrow$ CLO3.
* **Quy tắc điều chỉnh điểm cá nhân:** điểm cá nhân = điểm tiêu chí 1–6 của nhóm + điểm tiêu chí 7 của sinh viên. Nếu sinh viên không giải thích được bất kỳ phần mã hoặc cấu hình nào mình khai là tác giả, hoặc tỷ lệ đóng góp dưới 10%, GV giới hạn điểm cá nhân tối đa 5,0. Phiếu đánh giá đồng đẳng dùng để đối chiếu khi tỷ lệ đóng góp tự khai có dấu hiệu bất thường. Vi phạm mục Đạo đức và an toàn khi thực nghiệm: cả đề tài nhận 0 điểm.
* **Quy định trừ điểm nộp trễ:** -1: Sau 1 ngày; -2 điểm nếu lớn hơn 1 ngày;