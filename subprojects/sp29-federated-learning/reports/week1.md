# Báo cáo tuần 1 (M1) — SP29 · federated learning [WP6, EXT]

**GitHub username:** `thanhhai5499`
**Repo của đề tài (code SP29):** https://github.com/thanhhai5499/BlockChain_SP29/tree/main/subprojects/sp29-federated-learning
**Commit trong tuần 1:**
- [`ac30391`](https://github.com/thanhhai5499/BlockChain_SP29/commit/ac30391da34e4d689e94a1d69e1f235c3269cdcc) (12/12/2026): design doc, schema + interface Solidity đã freeze, skeleton `fedlearn` + `FLCoordinator`, 40 test, CI
- [`fbf0c14`](https://github.com/thanhhai5499/BlockChain_SP29/commit/fbf0c14) (12/12/2026): thư mục `evidence/week1/` (log pytest, link CI)

> Repo chung của môn `phunghx/BlockChain` là private, em chưa được add nên chưa mở được nhánh `sp29-thanhhai` và merge request. Em xin thầy add username **thanhhai5499**. Code đang để trong repo public ở trên, đúng cấu trúc `subprojects/sp29-federated-learning/`. Khi được add, em sẽ đẩy sang nhánh `sp29-thanhhai` và mở MR.

## 1. Công việc đã làm

| # | Việc | Link |
|---|---|---|
| 1 | Đọc và chạy reference implementation `labs/week06` (agentchain.py, AlertConsensus.sol, ResponsePlaybook.sol): 5/5 test pass | [log](https://github.com/thanhhai5499/BlockChain_SP29/blob/main/subprojects/sp29-federated-learning/evidence/week1/pytest_labs_week06.log) |
| 2 | Viết design doc M1: mục tiêu và 2 claim cần chứng minh (C1: mô hình federated có F1 cao hơn mô hình của từng tổ chức; C2: median/Krum hạn chế được worker bị đầu độc, FedAvg thì không), kiến trúc, quy trình một round, ràng buộc Krum n > 2f+2, cách commit model delta lên chain, threat model, cách chia CIC-IDS2017 cho các tổ chức, kế hoạch đánh giá | [docs/design.md](https://github.com/thanhhai5499/BlockChain_SP29/blob/main/subprojects/sp29-federated-learning/docs/design.md) |
| 3 | Freeze interface: Solidity `IFLCoordinator` và 5 JSON Schema (`FLRoundConfig`, `ModelUpdateCommitment`, `AggregationResult`, `LabelledFlow`, `Alert`) kèm file ví dụ đã được validate | [contracts/IFLCoordinator.sol](https://github.com/thanhhai5499/BlockChain_SP29/blob/main/subprojects/sp29-federated-learning/contracts/IFLCoordinator.sol), [schemas/](https://github.com/thanhhai5499/BlockChain_SP29/tree/main/subprojects/sp29-federated-learning/schemas) |
| 4 | Skeleton: package `fedlearn` (aggregator mean/median/Krum, commitment hash, logistic model, schema validator, chain glue theo labs/week06) và contract `FLCoordinator.sol` | [src/fedlearn/](https://github.com/thanhhai5499/BlockChain_SP29/tree/main/subprojects/sp29-federated-learning/src/fedlearn), [contracts/FLCoordinator.sol](https://github.com/thanhhai5499/BlockChain_SP29/blob/main/subprojects/sp29-federated-learning/contracts/FLCoordinator.sol) |
| 5 | Unit test: 40 test pass (schema + ví dụ, aggregator, model + commitment, `FLCoordinator` chạy trên EVM in-process) | [tests/](https://github.com/thanhhai5499/BlockChain_SP29/tree/main/subprojects/sp29-federated-learning/tests), [log](https://github.com/thanhhai5499/BlockChain_SP29/blob/main/subprojects/sp29-federated-learning/evidence/week1/pytest_sp29.log) |
| 6 | CI GitHub Actions chạy pytest cho SP29 | [.github/workflows/sp29.yml](https://github.com/thanhhai5499/BlockChain_SP29/blob/main/.github/workflows/sp29.yml) |

## 2. Trạng thái interface

**Đã freeze tại M1** (bảng ở mục 9 của design doc). Change request gửi các nhóm khác:
- SP6: thêm role bit `Trainer` cho FL worker. Trong lúc chờ, worker đăng ký với role `Analyst`.
- SP16: xác nhận tên feature và tên field của `Alert`. SP29 sẽ theo file schema của SP16.

## 3. CI

**Xanh.** Run trên commit `ac30391`: https://github.com/thanhhai5499/BlockChain_SP29/actions/runs/48908453328

## 4. Tích hợp

- Đã test với `AgentRegistry` (lab week03, interface của SP6) qua `isActive()`: `FLCoordinator` chỉ nhận update từ worker đang active.
- Chưa tích hợp với SP16 (chờ SP16 freeze schema `LabelledFlow`/`Alert`).

## 5. Bằng chứng

Thư mục [evidence/week1/](https://github.com/thanhhai5499/BlockChain_SP29/tree/main/subprojects/sp29-federated-learning/evidence/week1):
- `pytest_sp29.log`: 40 passed
- `pytest_labs_week06.log`: 5 passed
- `README.md`: link CI run và lệnh để chạy lại

## 6. Số giờ

| Việc | Giờ |
|---|---|
| Đọc handbook, paper (FedAvg, Krum, coordinate-wise median, BlockFL) | 5 |
| Chạy labs/week06 | 2 |
| Viết design doc | 4 |
| Schema + interface Solidity | 3 |
| Skeleton code + test + CI | 6 |
| **Tổng** | **20** |

## 7. Khó khăn / rủi ro

- Chưa có quyền vào repo `phunghx/BlockChain` nên chưa mở được merge request (xin thầy add `thanhhai5499`).
- Krum cần n > 2f+2, tức ít nhất 5 worker khi f = 1, nên test Byzantine sẽ dùng 2 worker cho mỗi tổ chức.
- CIC-IDS2017 lớn (~2.8 triệu flow): dùng một tập con cố định, lấy mẫu phân tầng cho mỗi tổ chức, ghi lại kích thước.

## 8. Kế hoạch tuần 2

- Loader CIC-IDS2017 và chia thành 3 slice non-IID cho 3 tổ chức.
- Driver cho worker và coordinator, chạy trọn một round trên chain (commit hash delta, aggregate, finalize).
- Unit test cho loader/slice và cho round đầy đủ; giữ CI xanh.
- Chạy baseline từng tổ chức (single-org) đầu tiên.
- Khi được add vào repo chung: đẩy code sang nhánh `sp29-thanhhai`, mở MR.
