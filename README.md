Stage139: ERROR Frame + Exception Normalization (QSP)
MIT License © 2025 Motohiro Suzuki

## 概要
Stage139 は QSP (Quantum-Safe Protocol) の transport/async 通信において、
**異常入力・攻撃入力・署名不正**などの“失敗”を、プロトコルとして安全に扱うための段階です。

この段階での主目的は「暗号を強くすること」ではなく、
**落ち方（失敗の仕方）を仕様化して安定化すること**です。

---

## Stage139で達成したこと（要点）
- **ERRORフレーム**によるエラー通知（プロトコル上の明示）
- **例外の正規化**（Python例外をそのまま撒き散らさない）
- **デコード失敗・短いヘッダ・不正magic・過大長など**を安全に処理
- **署名検証失敗（verify=False）時の安全なセッション終了**
- fuzz などの“壊れた入力”に対して、サーバがクラッシュせずログに残す

---

## 使い方
### 1) サーバ起動
```bash
python run_server139.py
2) クライアント実行（正常系の確認）
bash
コードをコピーする
python run_client139.py
3) ベンチマーク（TEXT連打など）
bash
コードをコピーする
python run_bench139_text.py
4) fuzz（壊れたフレーム/短いヘッダ等を投入）
bash
コードをコピーする
python run_fuzz139.py
期待される挙動（観測ポイント）
正常系（署名が成立する場合）
HANDSHAKE が成立し、TEXT が ACK される

REKEY 等が段階に応じて動作（※本段階の主眼は“失敗の安定化”）

異常系（署名不正 / 破損フレーム / 短いヘッダ等）
サーバが クラッシュしない

DECODE_ERROR や verify=False をログで観測できる

セッションが安全に閉じる（クライアントは IncompleteRead/SHORT_HEADER などになり得る）

これは「危険な入力を受けたので切断した」結果として妥当

フォルダ構成（例）
markdown
コードをコピーする
stage139/
  api/
    qsp_server_async.py
    qsp_client_async.py
  transport/
    message_frame.py
  diagnostics/
    logging_config.py
    bench_runner.py
    fuzz_tester.py
  qsp_core/
    key_manager.py
    sig_adapter.py
    (その他: 将来拡張用の保留部品)
  run_server139.py
  run_client139.py
  run_bench139_text.py
  run_fuzz139.py
  README.md
  LICENSE
セキュリティ上の意図
“失敗”を安全に扱えるプロトコルは、暗号の強度以前に重要です。

攻撃者が壊れた入力を送っても、

例外でプロセスが落ちる

状態が壊れる

予期せぬ動作になる
ことを防ぎます。

License
MIT License © 2025 Motohiro Suzuki
See LICENSE.