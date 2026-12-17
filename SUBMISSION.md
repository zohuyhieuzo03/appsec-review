# Submission: appsec-review

## Project description (170 / 180 characters)

> AppSec PR reviewer on Fireworks Nexus auto routing: flags injection, IDOR, secrets, SSRF and more in a PR diff with exact lines, fixes and missing tests, as a PR comment.

## Track

Indie (solo).

## Checklist before submitting (due Mon Dec 21, 04:59 UTC = 11:59 VN)

- [ ] Create a public GitHub repo on a personal account (not the work account) and push `main`.
- [ ] Replace `<owner>` in README's GitHub Action example with the repo owner.
- [ ] Record the demo video with your own voice from the script below (no AI voice).
- [ ] Screenshots, account details redacted: Nexus Analytics > Usage (https://nexus.fireworks.ai/routing) and Savings (https://nexus.fireworks.ai/savings).
- [ ] Paste the description above into the form.

## Demo video script (about 2 min 25 s)

Read the English column aloud. The Vietnamese column is the same text, for reference. Speaking pace about 150 words per minute.

### Segment 1: the problem and who it's for (about 35 s)

**On screen:** title card, then a long PR in GitHub.

| English (read aloud) | Tiếng Việt |
|---|---|
| Hi, I'm Hieu. I work in application security and vulnerability management. In most companies there is one security engineer for dozens of developers, and pull requests merge every hour. Security review comes weeks later, if it comes at all. Scanners find patterns, but they miss the things that hurt most: a delete endpoint with no ownership check, a new route with no test for the forbidden case. So I built appsec-review, a security reviewer that runs on every pull request, for developers and for the AppSec engineers supporting them. | Xin chào, mình là Hiệu, làm application security và quản lý lỗ hổng. Ở hầu hết công ty, một kỹ sư bảo mật phải lo cho hàng chục developer, còn pull request thì merge mỗi giờ. Review bảo mật thường đến sau vài tuần, nếu có. Scanner bắt được pattern, nhưng bỏ sót những thứ nguy hiểm nhất: endpoint xoá không kiểm tra quyền sở hữu, route mới không có test cho trường hợp bị cấm. Vì vậy mình làm appsec-review, một reviewer bảo mật chạy trên mọi pull request, cho developer và cho các kỹ sư AppSec hỗ trợ họ. |

### Segment 2: what I built and how Nexus is used (about 40 s)

**On screen:** README "How it works" diagram, then `appsec_review/llm.py` showing `"model": "auto"`.

| English (read aloud) | Tiếng Việt |
|---|---|
| It's a small Python CLI and a GitHub Action. It takes a diff from a file, from git, or straight from a GitHub PR URL. First it numbers every changed line, so the model cites real lines instead of guessing. Then each file is reviewed in parallel through the Fireworks endpoint with the model set to auto, so Nexus picks the model for every call. A final triage call removes false positives and merges duplicates. The output is a PR comment and JSON: severity, file and line, why it's exploitable, a code fix, and the security tests the PR is missing. | Đây là một CLI Python nhỏ kèm GitHub Action. Nó nhận diff từ file, từ git, hoặc trực tiếp từ URL của PR trên GitHub. Đầu tiên nó đánh số từng dòng thay đổi, để model trích đúng dòng thật chứ không đoán. Sau đó từng file được review song song qua endpoint của Fireworks với model đặt là auto, nên Nexus tự chọn model cho mỗi lần gọi. Một lần gọi triage cuối loại bỏ false positive và gộp trùng lặp. Kết quả là một comment trên PR và JSON: mức độ nghiêm trọng, file và dòng, vì sao khai thác được, cách sửa bằng code, và các test bảo mật mà PR còn thiếu. |

### Segment 3: working demo with a real input (about 38 s)

**On screen:** terminal. Show `examples/sample-pr.diff` briefly, run `./examples/run-demo.sh`, let the progress lines print, then open `out/review.md` rendered (VS Code preview or GitHub).

| English (read aloud) | Tiếng Việt |
|---|---|
| Here is a real pull request on a small Flask notes service. It adds six new endpoints. I run the demo script. You can see each file go to Nexus, and which model served it. About fifteen seconds later we have the review. Two criticals: SQL injection in search, and pickle deserialization from a cookie, which is remote code execution. Then the delete endpoint with no owner check, path traversal in export, SSRF in the URL import, and command injection in backup. Every line number matches the code. And at the bottom, the tests this PR should have shipped with. | Đây là một pull request thật trên một service ghi chú nhỏ viết bằng Flask. Nó thêm sáu endpoint mới. Mình chạy script demo. Có thể thấy từng file được gửi tới Nexus, và model nào đã xử lý. Khoảng mười lăm giây sau là có kết quả review. Hai lỗi critical: SQL injection ở chức năng tìm kiếm, và deserialize pickle từ cookie, tức là thực thi code từ xa. Tiếp theo là endpoint xoá không kiểm tra chủ sở hữu, path traversal ở export, SSRF ở import URL, và command injection ở backup. Mọi số dòng đều khớp với code. Và ở cuối là các test mà PR này lẽ ra phải có. |

### Segment 4: favorite Nexus feature (about 32 s)

**On screen:** the report footer and the JSON `nexus` block with `served_models`, then the Nexus Analytics page (redacted).

| English (read aloud) | Tiếng Việt |
|---|---|
| My favorite feature about Fireworks Nexus is the auto router. I wrote one line, model equals auto, and in one review Nexus sent the big application file to GLM, the small test file to a DeepSeek flash model, and the triage step to the ultrafast variant. The response tells me which model served each call, so I print it in every report. I never had to pick or tune a model, and the Analytics page shows me the spend per model. | Tính năng mình thích nhất ở Fireworks Nexus là auto router. Mình chỉ viết một dòng, model bằng auto, và trong một lần review Nexus gửi file ứng dụng lớn cho GLM, file test nhỏ cho một model DeepSeek flash, và bước triage cho bản ultrafast. Response cho biết model nào đã xử lý từng lần gọi, nên mình in nó ra trong mọi báo cáo. Mình không phải tự chọn hay tinh chỉnh model nào, và trang Analytics cho mình thấy chi phí theo từng model. |

Notes for recording:

- The model names in segment 4 come from a real run (see the JSON `nexus` block); routing varies between runs, so if your take shows different models, say the ones on screen.
- Open the Nexus Analytics page before recording segment 4 so the per-model spend is on screen when you mention it.
- The segment 1 line "Hi, I'm Hieu" is the only personal detail; keep it or replace it as you like.
