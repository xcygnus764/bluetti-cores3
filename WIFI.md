# Wi-Fi / Siri 操作（このプロジェクトで追加した機能）

Wi-Fi は初期状態ではオフです。設定するまでは、Wi-Fi なしの版と同じように動きます。

## 1. iPhone のテザリングを用意

- 設定 →「インターネット共有」→「ほかの人の接続を許可」をオン
- 同じ画面の **「互換性を優先」もオン**（CoreS3 は 2.4GHz の Wi-Fi にしかつながらないため）

## 2. CoreS3 に Wi-Fi を設定

1. 左上を2秒長押し → REGISTERED 画面の **WIFI** → **SETUP**
2. iPhone の Wi-Fi で `BLUETTI-SETUP`（パスワード `bluetti1234`）につなぐ
3. Safari で `http://192.168.4.1` を開き、テザリングのネットワーク名（iPhone の名前）とパスワードを入れて「保存して接続」
4. iPhone の Wi-Fi を元に戻す。WI-FI 画面が **CONNECTED** になり ADDRESS が出れば成功

WI-FI 画面の **WIFI ON / OFF** で、いつでも Wi-Fi を止められます（設定は残ります）。

## 3. 動作確認

Safari で `http://bluetti.local`（開けなければ WI-FI 画面の ADDRESS）を開くと、状態と AC/DC ボタンが出ます。

## 4. 命令の一覧（URL）

| URL | 動作 |
|---|---|
| `/api/ac?on=1` / `?on=0` | AC オン / オフ |
| `/api/dc?on=1` | DC オン |
| `/api/dc?on=0&confirm=1` | DC オフ（`confirm=1` がないと実行しない） |
| `/api/say` | 状態を日本語の1文で返す（Siri の読み上げ用） |
| `/api/status` | 状態を JSON で返す |

どれも末尾に `&st=2` のように登録番号を付けると、その機器を操作します（付けなければ画面に表示中の機器）。

## 5. Siri 用ショートカット（ショートカットアプリ）

| 名前（Siri に話す言葉） | 中身 |
|---|---|
| ACオン | 「URLの内容を取得」`http://bluetti.local/api/ac?on=1` →「テキストを読み上げる」 |
| ACオフ | 同じく `.../api/ac?on=0` |
| DCオン | `.../api/dc?on=1` |
| DCオフ | 確認（「メニューから選択」など）を挟んでから `.../api/dc?on=0&confirm=1` |
| 電源の状態 | `.../api/say` →「テキストを読み上げる」 |

## 注意

- Bluetooth と Wi-Fi は同じアンテナを使うため、Wi-Fi オン中は Bluetooth の通信が少し遅くなることがあります。
- 認証はありません。同じネットワークにつながった人なら誰でも操作できます。テザリングなど信頼できるネットワークだけで使ってください。
- ログは `[wifi]` で始まる行に出ます。
