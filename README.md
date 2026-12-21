# AETHER Escrow Verifier — OpenSSH 1-Second Offline DSSE Audit Pack Verifier

**外部クラウド AI 送信 0 バイト × 48 時間・暗号証明つき納品前セキュリティ検収『AETHER Sovereign Escrow』のクライアント側・独立検証ツール（ゼロ依存・MIT ライセンス）**

[![Verify Offline OpenSSH DSSE Verifier](https://github.com/p9771519-gif/aether-escrow-verifier/actions/workflows/ci.yml/badge.svg)](https://github.com/p9771519-gif/aether-escrow-verifier/actions/workflows/ci.yml)

---

## なぜこのツールが必要か（Why OpenSSH Offline Verification?）

日本の SIer・受託開発会社が金融機関（FISC）・自治体（総務省ガイドライン）・大企業へシステムを納品する際、従来の PDF 脆弱性診断書には 3 つの課題がありました：

1. **改ざん検証不能**：診断報告書や CycloneDX SBOM が提出前に書き換えられていないことを数学的に証明できない
2. **外部クラウド AI 送信リスク**：機密ソースコードをクラウド型 AI ツールに送ること自体が NDA 違反になる
3. **預かりデータ消去の「口約束」**：監査のために預けたソースコードが本当に消去された証拠が残らない

**AETHER Sovereign Escrow** は、完全ローカル完結で生成した全成果物（HTML 報告書・CycloneDX 1.5 SBOM・送信リクエスト連鎖ログ・クリーンルーム完全消去証明書）に **in-toto / DSSE + OpenSSH Ed25519 署名** を付与します。
発注元は本リポジトリの単一スクリプト（外部パッケージ 0 個）と標準の `ssh-keygen` だけで、**オフラインのまま 1 秒で改ざん有無とデータ消去証明を独立検証**できます。

---

## クイックスタート（Usage）

```bash
# 1. テストスイートで OpenSSH Ed25519 DSSE 検証・改ざん検知・パストラバーサル防御を確認
python -m unittest discover -s tests -v

# 2. 受領した AETHER_AUDIT_PACK フォルダをオフライン検証
python verify_audit_pack_offline.py /path/to/AETHER_AUDIT_PACK
```

正常時の出力例：

```json
{
  "ok": true,
  "envelopes_verified": 2,
  "artifacts_verified": [
    "audit_report.html"
  ],
  "wipe_attestation_verified": true
}
```

---

## AETHER Sovereign Escrow サービス詳細・実物サンプル

- **公式ポータル・ROI 試算・先着 3 社 無料パイロット申込**：https://aether-sovereign-escrow.aether-escrow.workers.dev/
- **実物 202 件検出デモ報告書（インタラクティブ HTML）**：https://aether-sovereign-escrow.aether-escrow.workers.dev/demo_report.html
- **SIer CTO・社内稟議用 提案デッキ（PDF 印刷対応）**：https://aether-sovereign-escrow.aether-escrow.workers.dev/proposal_deck.html
- **技術ガイド**：
  - [金融・FISC 要件システムで外部 AI を使わず 48 時間で納品前セキュリティ証跡を作る方法](https://aether-sovereign-escrow.aether-escrow.workers.dev/guides/fisc-local-audit.html)
  - [自治体システム納品で求められる SBOM・脆弱性診断・データ完全消去証明の実務](https://aether-sovereign-escrow.aether-escrow.workers.dev/guides/municipality-sbom-wipe-proof.html)
  - [SIer の納品前脆弱性診断コストを 70% 以上削減し納期を 3 週間から 48 時間へ短縮する方法](https://aether-sovereign-escrow.aether-escrow.workers.dev/guides/sier-48h-escrow-cost.html)

---

## Security & Legal Policy

- This repository contains **only** the public, MIT-licensed offline cryptographic verifier. It contains zero proprietary audit engines, zero credentials, and zero scanning payloads.
- AETHER Sovereign Escrow audits **exclusively** systems covered by a signed written authorization (`ScopePassport`). Unauthorized scanning is strictly prohibited.
