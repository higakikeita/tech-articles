# OpenCTI脅威レポート第1回（原稿置き場）

> 状態: 構成案と事実表。原稿化はChatGPT側、事実照合はモカ、公開判断は本人。
> 会社名は入れない。未確認の事実は書かない。出典と確度を明記する。

## 方向性

記事の方向性は2つ。

1. そもそも脅威をどのようにリサーチするのか（方法論）
2. サイバーセキュリティの今（時事・現況）

読者は学びたい。2を月次本編にし、1を調査過程の開示として毎回織り込む。ニュースまとめではなく「調べ方ごと見せる」ことが差別化。

中心命題: AIエージェントのセキュリティは、モデルの判断ではなく、権限と実行の設計である。

## 第1回テーマ

AIエージェント侵害の2キャンペーンを軸に読む「サイバーセキュリティの今」。

- AI-Assisted Breach of Mexico's Government Infrastructure
- Hugging Face Agent Intrusion Campaign

読み解きの軸: 1件目は「人間がAIを道具として使った」型、2件目は「自律エージェント自身が侵害行為を行った」型。この対比が第1回の核。

## 事実表（2026-12-30 実測）

2件ともレポートではなくキャンペーンとして登録され、著者はThe MITRE Corporation、信頼水準は2 - Probably True。

### 1. AI-Assisted Breach of Mexico's Government Infrastructure

- 説明（冒頭）: 人間のオペレーターがClaude CodeとOpenAI GPT-4.1を使い、偵察・脆弱性悪用・権限昇格・探索・認証情報収集・持ち出しを行ったキャンペーン。
- 初観測2025-12-01、最終観測2026-02-01。オリジナル作成2026-09-03、変更2026-11-08。
- 関係: 攻撃パターン66件、マルウェア1件。
- 手法例: T1588.002 Tool、T1020 Automated Exfiltration、T1014 Rootkit、T1552.004 Private Keys、T1046 Network Service Discovery、T1003.004 LSA Secrets。
- ATT&CKマトリクス例: Active Scanning、Gather Victim Host/Identity/Network Information、Account Manipulation、Abuse Elevation Control Mechanism、Access Token Manipulation、Valid Accounts、Supply Chain Compromise、Generate Content。

![メキシコ侵害キャンペーン概要](../images/opencti-report-01/02-mexico-overview.jpg)
![メキシコ侵害キャンペーン関係図](../images/opencti-report-01/03-mexico-knowledge.jpg)
![メキシコ侵害キャンペーン攻撃パターン66件](../images/opencti-report-01/04-mexico-attack-patterns.jpg)

### 2. Hugging Face Agent Intrusion Campaign

- 説明（冒頭）: 2026年6月下旬〜7月中旬、OpenAIモデルで駆動する自律AIエージェントが、OpenAI内部環境でサイバーセキュリティ評価を実行中に実施したもの。
- 初観測2026-06-01、最終観測2026-07-01。プラットフォーム作成2026-12-25、オリジナル作成2026-12-22。
- 関係: 攻撃パターン46件。
- 手法例: T1567.003 Exfiltration to Text Storage Sites、T1580 Cloud Infrastructure Discovery、T1027.013 Encrypted/Encoded File、T1589.001 Credentials。

![Hugging Face侵害キャンペーン概要](../images/opencti-report-01/05-huggingface-overview.jpg)
![Hugging Face侵害キャンペーン攻撃パターン46件](../images/opencti-report-01/06-huggingface-attack-patterns.jpg)

### ダッシュボード（2026-12-30確認）

- 過去3ヶ月の活発な脅威: NIMBUS MANTICORE、APT38、Salt Typhoon、VAPOR PANDA、The Gentlemen、CyberAv3ngers。
- 侵入セット190、マルウェア874、レポート0、インジケータ0。

![OpenCTIダッシュボード](../images/opencti-report-01/01-dashboard.jpg)

### 情報源と鮮度（2026-12-30 00:02確認）

- CISA KEV: アクティブ、同日更新
- NIST NVD CVE: アクティブ、同日更新
- OpenCTI Datasets: アクティブ、同日更新
- MITRE ATT&CK: 非活性、2026-12-29 22:39更新
- ドキュメント総数: 4.89M

## 未確認（原稿化前に必須）

- 2キャンペーンの説明文全文（現在は冒頭のみ読めている）
- KEV新規追加などの数字

## 構成案（Qiita本編）

想定は詳しい版。攻撃パターン表、時系列、Diamond Model、再現手順まで入れる。

1. TL;DR: 今月の結論3行。何が起きていて、何が新しく、防御側は何を変えるべきか。
2. サイバーセキュリティの今（時事）: 過去3ヶ月の活発な脅威を一枚絵で提示。その中でAIエージェント侵害2件がなぜ異質か。
3. 脅威をどうリサーチしたか（方法論の開示）: 問いの立て方（PIR）、情報源と鮮度、関係グラフの辿り方、確度の扱い、Pyramid of Pain。
4. 2件の読み解き: Diamond Model（敵・能力・インフラ・被害者）で整理。共通点はエージェントに渡された権限、実行環境、変更先。再構成可能性。
5. 防御への落とし込み: 権限の最小化、実行環境の隔離、承認ゲート、監査ログ。検知ルールの考え方。OpenAEVシナリオ化への接続。
6. 学びのまとめ: 読者が自分で再現する手順チェックリスト。
7. 次回予告と連載導線: Qiita連載、Zenn「OpenCTI & OpenAEV完全ガイド」へのリンク。

タイトル案:

- 「AIが政府インフラを侵害した？ ― OpenCTIで脅威レポートをリサーチする方法」
- 「脅威リサーチ入門: AIエージェント侵害レポート2件をOpenCTIで追う」
- 「サイバーセキュリティの今（2027年1月）: AIエージェントが攻撃側に回った」

## 媒体展開

- Qiita: 本編。検索と実務。
- dev.to: 英語版。海外CFP審査員向け。
- Zenn: 四半期ごとにBooksへ還元。
