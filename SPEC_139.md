Stage139 Specification
## QSP Async Client/Server – ERRORフレーム + 例外正規化（運用品質強化）

## 目的
Stage139 は Stage138（署名成功パス＝正規セッション確立）を **一切後退させず維持**したまま、以下を達成する：

1. **ERRORフレーム**を正式導入し、異常系を「例外ログ」ではなく「プロトコル上の応答」として扱う  
2. transport / decode / state / signature の異常を **正規化（統一ルール化）**し、挙動を予測可能にする  
3. fuzz等の不正入力に対しても、可能な限り **セッション単位で安全に遮断**し、サーバ全体を継続稼働させる

---

## 前提（Stage138の保持事項）
- 署名付き HANDSHAKE 成功 → **正規セッション確立**
- ESTABLISHED 前の TEXT/REKEY は **fail-fast（即CLOSE）**
- 正規セッション中のフレームは **全て署名検証**（verify=True が成立する設計）
- seq は単調増加（replay/順序逆転は拒否）
- bench / fuzz のテスト基盤は維持

---

## スコープ
### In Scope
- ERRORフレーム（QSPFrameType.ERROR）の送信・受信・ログ
- 例外/異常の分類と「ERROR or CLOSE」への変換（例外正規化）
- エラーコード体系（最小で運用可能なセット）
- サーバ側の例外ログの過剰出力抑制（“handler crashed” を “handled error” に）
- テスト（正常系/異常系/bench/fuzz）の期待挙動定義

### Out of Scope
- SPHINCS+ 署名差し替え（次段階）
- レート制限（rate-limit）（次段階）
- 暗号化Record層の本格実装（別段階）

---

## フレーム仕様
### ERRORフレーム
- frame_type: `ERROR (5)`
- payload: **UTF-8 JSON**（最小構造）
- signature: **原則付与**
  - 正規セッション確立後（ESTABLISHED）は **署名必須**
  - セッション未確立（INIT）時は、可能なら署名するが、**“送れる場合のみ”**（例：ヘッダ破損などでは送れない）

#### payload JSON（最小）
```json
{
  "code": "BAD_SIG",
  "detail": "optional short message",
  "close": true
}
code：必須（文字列）

detail：任意（短い説明。長文は禁止）

close：必須（true/false）

true の場合：ERROR送信後に CLOSE へ移行（または即切断）

false の場合：回復可能なケースのみ（Stage139では原則 true）

エラーコード体系（Stage139 最小セット）
1) transport / decode 系
SHORT_HEADER：ヘッダ長不足（readexactly失敗等）

BAD_MAGIC：magic不一致

BAD_VERSION：version不一致

LEN_MISMATCH：宣言長と実データ不整合

LEN_TOO_LARGE：payload_len/sig_len が上限超過

2) protocol / state 系
STATE_VIOLATION：INITでTEXT/REKEY等

UNKNOWN_FRAME：未定義 frame_type

SEQ_REPLAY_OR_REORDER：seq逆行/重複

3) crypto / auth 系
BAD_SIG_HANDSHAKE：HANDSHAKE署名不正

BAD_SIG：正規セッション中の署名不正

例外正規化ルール（サーバ）
基本方針
例外は「クラッシュ」ではなく 分類→応答→終了に変換する

セッション単位で処理し、accept loop は生存させる

ログは “例外スタック大量出力” を避け、要点（code/peer）中心にする

変換規則（概念）
decode前（magic/version/lengthなど）
→ ERROR(code=BAD_MAGIC等, close=true) を 送れる場合のみ送る
→ 送れない場合は 静かに切断

INIT中（HANDSHAKE以外）
→ ERROR(code=STATE_VIOLATION, close=true) → CLOSE

署名検証失敗
→ ERROR(code=BAD_SIG(_HANDSHAKE), close=true) → CLOSE

未知フレーム
→ ERROR(code=UNKNOWN_FRAME, close=true) → CLOSE

予期しない例外（実装バグ扱い）
→ ERROR(code=INTERNAL_ERROR, close=true)（送れる場合）→ CLOSE
→ ログは exception を残すが、セッション継続はしない

送信順序（推奨）
エラー時は ERROR → CLOSE の順（送れる場合）

ただし transport破損等で応答不能なら CLOSE無しで切断してよい

期待動作（Acceptance Criteria）
正常系
署名付き HANDSHAKE 成功 → ESTABLISHED

TEXT/REKEY/CLOSE が全て verify=True で通る

bench（例：200回TEXT）で成功し続ける

異常系（fuzz/攻撃）
BAD_MAGIC 等の入力で サーバプロセス全体が停止しない

“handler crashed” のようなノイズログが 基本的に出ない

可能な場合は ERROR が返り、必ずセッションが終わる（close=true）

テスト要件
run_client138 / run_server138 相当の正常系動作確認（Stage139でも継続）

bench：rpsの数値は変動してよいが、**成功率100%**を優先

fuzz：全ラウンドでサーバ生存、かつセッション単位で遮断

追加：状態違反（HANDSHAKE前TEXT）→ STATE_VIOLATION が返る（返せる場合）

実装メモ（設計境界）
transport.message_frame の責務：フレーム境界の確定（読み取り/検証）

server/client の責務：状態・署名・エラー正規化（ERROR/CLOSE運用）

例外は「ログに出す」だけでなく「プロトコル上のコード」に落とす（Stage139の核心）

MIT License © 2025 Motohiro Suzuki