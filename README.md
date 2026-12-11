# jusnity-tenant-authorization-lab-sojitz

2026年4月23日に双日テックイノベーション株式会社が公表した「[「おべんとね！っと」における個人情報流出に関するお詫びとご報告](https://www.sojitz-ti.com/ja/press/obentonet_information_apology/main/00/link/obentonet_information_apology.pdf)」（PDF）に書かれた構造要因（委託先の週次自動更新で追加された「ブロックアドレス検索/一覧」機能で、ユーザ管理者に表示させる範囲のアクセス制御の実装が不適切だった）を手がかりに、**複数組織（テナント）で共有する管理画面の認可制御**を、ローカル環境（`127.0.0.1`）で再現・修正演習できる非公式の学習用リポジトリです。

解説記事（公式発表の整理・多層対策・AIエージェント修正実測）：[テナント間の認可制御の不備とは｜「おべんとね！っと」の事例とDocker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/tenant-authorization-lab-sojitz/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**であり、双日テックイノベーション株式会社、および公式発表に登場する委託先・プラットフォーム提供者と提携・認定・公式の関係にはありません。
> - 公式発表は、ユーザ管理者のアカウントで「一定の条件の下」他組織の情報を閲覧できる状態にあったと書いていますが、**その条件の中身、範囲の絞り込みの誤り方、使用言語・DB・URL設計、修正コードの中身は公表されていません**。本リポジトリはそれらを推測・特定するものではなく、教材用に創作した最小構成で置き換えています。
> - 実在のサービス・製品の既知の脆弱性（CVE 等）を突くコードは含みません。データはすべて架空です（氏名・`@example.invalid`・`090-0000-00xx`・東京都サンプル区）。
> - 第三者が管理するシステムへ検証スクリプトや特殊なリクエストを実行しないでください。実在する個人情報や認証情報を投入しないでください。
> - 教材用のデモ資格情報（固定トークン・固定DBパスワード）を含む意図的な脆弱環境です。インターネットへ公開したり、本番・社内システムへ流用したりしないでください。
> - **隔離条件**：共有ネットワークに接続された端末で `main` ブランチを実行する場合は **Docker Engine 28.0.0 以降**を推奨します（Engine 28.0.0 未満では `127.0.0.1` バインドの公開ポートへ同一 L2 セグメントの他端末から到達できる場合があるため、旧版では隔離された演習環境でのみ実行してください）。起動中は不審な外部サイトをブラウザで閲覧せず、演習を終えたら必ず `docker compose down -v` でコンテナとボリュームを削除してください。

## ブランチ構成（演習用）

| ブランチ | 中身 | 用途 |
|---|---|---|
| `main` | **脆弱な構成 ＋ 再現スクリプト `scripts/reproduce.sh` ＋ 修正確認スクリプト `scripts/check_fix.sh`**（解答なし） | 不備の再現と、人またはAIエージェントによる多層修正の練習。`check_fix.sh` で自分の修正を確かめる |
| `solution` | **4層の修正済み構成（参考解） ＋ 参考解専用の厳密検証スクリプト `scripts/verify_fixed.sh`** | 修正後の答え合わせ用（`git checkout solution` で確認） |

## 構成図（`solution` ブランチ：参考解）

いま見ているのは `solution` ブランチ（4層の修正済み構成）です。脆弱な構成と再現スクリプト `scripts/reproduce.sh` は `main` ブランチにあります（`reproduce.sh` を参考解に当てると、不備が再現できないため失敗します）。

```text
[ブラウザ / curl]
   │  Authorization: Bearer <架空トークン>
   ▼
[Nginx gateway 127.0.0.1:20940] ──▶ [FastAPI api :8000] ──▶ [PostgreSQL db]
   （edge ネットワーク：ホストへの公開は      │   （api と db は internal ネットワークだけに接続。外部へは通信できない）
     gateway の1ポートだけ）                  ├─ 要求ごとに 承認ゲート（層3）→ 認証 → 操作権限（層2）の順に判定し、認可の判定まで進んだ要求の拒否はすべて記録（層4。入力形式の誤りによる 422 は対象外）
                                             ├─ GET    /api/admin/blocked-addresses[?q=]          検索語の有無に関係なく自組織の行だけ（層1）
                                             ├─ GET    /api/admin/blocked-addresses/export.csv     同上。user_admin だけがダウンロード可（層2）
                                             ├─ DELETE /api/admin/blocked-addresses/{block_id}     自組織の行だけ解除。他組織・存在しない行は同じ 404（層1）
                                             ├─ GET    /api/admin/member-export                    owner_review_status が approved のときだけ公開。公開時も user_admin の自組織分だけ（層3・層2）
                                             └─ admin_access_logs に許可・拒否を記録。メールアドレス・氏名・電話番号・トークン・検索語は残さない（層4）
```

架空の組織は3つ（`org_alpha`・`org_bravo`・`org_charlie`）、アカウントは5つです。

| トークン（架空） | 組織 | 役割 |
|---|---|---|
| `tok_alpha_admin` | `org_alpha` | `user_admin`（利用組織の管理者） |
| `tok_alpha_staff` | `org_alpha` | `org_staff`（担当者） |
| `tok_alpha_member` | `org_alpha` | `member`（一般利用者） |
| `tok_bravo_admin` | `org_bravo` | `user_admin` |
| `tok_charlie_admin` | `org_charlie` | `user_admin` |

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表（2026年4月23日）で確認できる事実 | 教材用に創作した実装（実システムの推定・特定ではありません） |
|---|---|
| **原因**：委託先が提供するECプラットフォームでは週1回のペースで自動的に定期アップデートが行われ、2023年10月31日の定期アップデートで「ブロックアドレス検索/一覧」機能を追加する際、表示させるべきブロックアドレスの範囲についてアクセス制御の実装が不適切だったため閲覧権限設定に誤りが生じた | **層1（テナント範囲）**：FastAPI の `/api/admin/blocked-addresses` で、検索語 `q` を付けた経路だけ SQL に自組織（`tenant_id`）の条件が無く、CSV ダウンロードと解除（DELETE）も組織を確かめない構成。「一定の条件」の中身は公表されていないため、検索語の有無という条件は**教材用の創作**です |
| **影響**：2023年10月31日22時16分頃〜2026年4月3日18時51分頃、ユーザ管理者のアカウントで一定の条件の下、自組織以外の利用者のメールアドレスや会員IDの一部を閲覧できる状態にあった。閲覧された可能性のある情報は会員ID 22,914件・ブロックアドレス12,883件。機能を利用したことのあるユーザ管理者アカウントは総数約4400アカウント中32アカウント。検索結果をダウンロードする機能は一度も使用されていないことを確認。閲覧された可能性のある情報の悪用は確認されておらず、本件に起因する被害に関する報告も受けていない（2026年4月23日の公表時点） | 架空の3組織・利用者9名・ブロックアドレス8件のみ。件数・期間・アカウント数は再現していません |
| **発覚と応急対応**：2026年4月3日に顧客からの問い合わせで判明し、同日、ユーザ管理者のアカウントからはブロックアドレス検索/一覧機能へアクセスできないように変更した | 本ラボの `solution` は応急対応（機能の遮断）ではなく、表示範囲そのものを直す修正と再発防止の仕組みを扱います（公式発表は根本修正の有無を書いていません） |
| **再発防止策①（予定）**：委託先による新規画面作成時および利用者情報を扱う機能の開発時の設計工程で、利用会社管理アカウントごとの操作可否（閲覧、ダウンロード、更新、削除等）を定義し、各操作に対する権限制御に設計が適切に反映されているかを委託先の標準仕様書作成チェック項目に設定する | **層2（操作権限）**：設計表 `role_permissions`（役割×機能×閲覧/ダウンロード/削除）を DB に置き、`main` ではそれを参照しない構成とした。表の中身（`org_staff` は閲覧のみ、`member` は不可など）は教材用の創作です |
| **再発防止策②（予定）**：委託先による個人情報の表示に関わる機能の新規及び既存機能開発の際は、機能リリース前のテスト環境で、サービス提供者（公表元）が事前に機能を確認し承認するプロセスを徹底する | **層3（リリース承認ゲート）**：週次更新で配備された機能と発注側の確認結果を表す `feature_releases` を置き、`main` では未確認（`pending`）の架空機能 `/api/admin/member-export` も稼働してしまう構成とした。機能名・日付・承認状態は教材用の創作です |
| 公式発表に記載なし（ダウンロード未使用や利用アカウント数を何で確認したか、ログの種類・保存期間は未公表） | **層4（操作記録）**：教材用に足した関連対策。`admin_access_logs` に、許可・拒否の両方を、メールアドレスや氏名を含めずに記録する。記録の保存期間・閲覧手順は本ラボでは扱わない |

## 必要環境

- **OS / シェル**：macOS / Linux（Windows の場合は WSL2）
- **Docker / Docker Compose v2**：Docker Engine 28.0.0 以降推奨（`docker version --format '{{.Server.Version}}'` で確認）
- **コマンド**：`curl`、`bash`、`python3`
- **ポート**：既定は `127.0.0.1:20940`。変更する場合はシェル環境変数 `LAB_PORT` を Compose とスクリプトの双方に渡してください（例：`LAB_PORT=20950 docker compose up -d --build` → `LAB_PORT=20950 ./scripts/verify_fixed.sh`）。

## このブランチでの確認手順

```bash
docker compose up -d --build
./scripts/verify_fixed.sh   # 参考解専用の厳密な検査
./scripts/check_fix.sh      # 書き方に依存しない検査（main で自分の修正を確かめるのと同じもの）
docker compose down -v
```

`ALL FIXED VERIFICATION CHECKS PASSED` と `ALL FIX CHECKS PASSED` が出れば、参考解が4つの観点を満たしています。どちらの検査も、途中で変えた架空データと承認状態を終了時に元へ戻します。

`scripts/verify_fixed.sh` は**参考解専用の厳密な検査**です。`main` の README の修正手順（4つの観点）に加えて、次の参考解固有の点まで完全一致で確かめるため、自分の修正にそのまま当てると、正しく直していても失敗します。自分の修正の確認には `scripts/check_fix.sh` を使ってください。

- `/ready` の `variant` が `hardened-solution` であること、拒否時の本文（`{"detail": "operation_not_permitted"}` など）と拒否のステータス（未認証 401・権限なし 403・他組織または存在しない行 404・未承認機能 404）
- `admin_access_logs` の各行（`decision`・`target_ref`・`returned_count` などの文字列と値）が要求と1件ずつ一致すること
- 検索語の `%` を LIKE のワイルドカードではなく文字として扱うこと（該当なし＝0件）、応答に `Cache-Control: no-store` が付くこと
- 承認状態を変えたとき、API を再起動せずに次の要求から開閉が切り替わること（`pending` の間は一覧・CSV・解除のすべてが 404）。承認された `member-export` も自組織の利用者だけを返し、`org_staff`・`member` には 403 を返すこと
- DB のアプリ用ロールの最小権限、api と db が internal ネットワークだけに接続していること（下記）

## 参考解の中身

| 層 | 参考解（`app/main.py`・`db/init.sql`・`docker-compose.yml`） |
|---|---|
| 層1 テナント範囲 | 一覧・検索・CSV は SQL で常に `b.tenant_id = <ログイン中アカウントの組織>` を付ける（クライアントが送る `tenant_id` は使わない）。解除は `WHERE block_id = ? AND tenant_id = ?` で、他組織の行と存在しない行を同じ 404 にする |
| 層2 操作権限 | 操作（view / download / delete）を `role_permissions` の列に対応させ、行が無ければ不可。未認証 401、権限なし 403 |
| 層3 リリース承認ゲート | 要求のたびに `feature_releases.owner_review_status = 'approved'` を確かめ、それ以外は 404。経路はコードに残し、承認状態だけで開閉する |
| 層4 操作記録 | 承認ゲート・認証・操作権限・他組織/存在しない行のどこで拒否しても、拒否を記録してから打ち切る（入力形式の誤りで FastAPI が 422 を返す要求は、認可の判定に進まないため記録しない）。許可も件数（`returned_count`）付きで記録する。解除と許可の記録は1つのトランザクションで確定させる。記録の保存期間・閲覧手順は扱わない |
| 追加の強化 | DB のアプリ用ロールは、設計表（`role_permissions`）と承認状態（`feature_releases`）を読み取りのみ、操作記録（`admin_access_logs`）を追記のみ、`portal_accounts` は認証に使う列だけを読める。検索語の LIKE エスケープ、CSV の数式インジェクション対策、`Cache-Control: no-store`。api は internal ネットワークだけに接続し、`cap_drop: ALL`・`no-new-privileges`・読み取り専用ファイルシステムで動かす |

> `db/init.sql` を変更した場合は、`docker compose down -v` でボリュームを消してから `docker compose up -d --build` で起動し直してください。DB のデータ領域が残っていると初期化 SQL が再実行されず、変更が反映されません。

## 停止・ブランチ切り替え

`main` と `solution` は Compose プロジェクト名を分けています（`jusnity-lab-d46-main` / `jusnity-lab-d46-solution`）。**ブランチを切り替える前に、必ず現在のブランチ側で `docker compose down -v` を実行してポートとボリュームを解放してください**。

```bash
docker compose down -v
git checkout main
```

## 関連リンク（Jusnity）

- 解説記事：[テナント間の認可制御の不備とは｜「おべんとね！っと」の事例とDocker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/tenant-authorization-lab-sojitz/)
- 実践演習の例題：[Jusnity の例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ（初回相談・見積もり無料）](https://jusnity.shian.space/contact/)
