# BLUETTI コントローラー（M5Stack CoreS3 版）

BLUETTI のポータブル電源に Bluetooth で直接つなぎ、残量・入出力・電力量を表示して、
AC / DC 出力をタッチで切り替える M5Stack CoreS3 用のプログラムです。
最大4台まで登録して同時に接続でき、Wi-Fi につなぐと iPhone の Siri やブラウザからも操作できます（Wi-Fi は初期状態でオフ）。
microSD カードを挿すと設定を自動でバックアップし、書き込みソフトで新しい版にしても設定が自動で戻ります。1分ごとの記録（CSV）も残します。

## どのガイドを読めばいい？

| あなた | 読むもの | 書き込み方法 |
|---|---|---|
| とにかく使いたい（プログラムの知識なし） | **`BLUETTI-CoreS3-easy-guide.pdf`**（かんたんガイド） | `BLUETTI-CoreS3-installer.exe` をダブルクリックして Burn |
| プログラムを変更したい・開発環境がある | **`BLUETTI-CoreS3-advanced-guide.pdf`**（上級者向けガイド） | VS Code ＋ PlatformIO でビルドして書き込み |

ファイル名をクリックし、右上のダウンロードボタン（↓）で1つずつダウンロードできます。

> `BLUETTI-CoreS3-installer.exe` で書き込むと、CoreS3 に保存された登録機器や設定は初期化されます。

## 動作確認済み

- 本体：M5Stack CoreS3（標準版）
- ポータブル電源：BLUETTI AORA300（Elite 300）、AORA10
- PC：Windows 11
- Wi-Fi / Siri：iPhone のテザリング経由で、ショートカット（Siri）からの AC / DC 操作と状態の読み上げ
- 書き込みソフト（`BLUETTI-CoreS3-installer.exe`）での書き込み
- microSD カード：設定の自動バックアップと、書き込み後の自動復元
- 画面の明るさ：内蔵の照度センサーで自動調整
- 残り時間（TIME LEFT、本体の計算値）、電池の電圧と W（BATT）、電池温度、機種からの定格容量の自動設定、bluetti-cores3.local/stats の統計グラフ（日・月・年）
- 内蔵照明のある機種（AORA10 など）の照明操作（消灯／クール／暖色／SOS、画面と bluetti-cores3.local）
- 外部照明（Grove - MOSFET を Port.A に接続、黄=SIG=G1 で PWM 調光 1〜10）：bluetti-cores3.local と Siri「明るさ0〜10」で点灯・調光・消灯（入力 5〜15V・2A まで）
- Siri：「Hey Siri、電源」→「1号機」〜「4号機」「次の号機」「残量は」「AC オン／オフ」「DC オン／オフ」「明るさ0〜10」（照明）

同じ世代（暗号化 V2 プロトコル）の他の機種でも動く可能性がありますが、未確認です。

## ファイル構成

| パス | 内容 |
|---|---|
| `BLUETTI-CoreS3-installer.exe` | 書き込みソフト（M5Stack EasyLoader で作成、Windows 用） |
| `BLUETTI-CoreS3-easy-guide.pdf` | かんたんガイド（書き込みと使い方） |
| `BLUETTI-CoreS3-advanced-guide.pdf` | 上級者向けガイド（開発環境・ビルド・配布ファイルの作り方を含む） |
| `WIFI.md` | Wi-Fi / Siri 機能の要点 |
| `platformio.ini` | ビルド設定 |
| `scripts/merge_bin.py` | ビルド後に書き込み用の1ファイル（`bluetti-cores3-merged.bin`）を作る |
| `src/main.cpp` | 本体プログラム（画面・タッチ・Bluetooth・Wi-Fi・SD カード・電力量計算） |
| `src/bluetti_crypto.*` | BLUETTI の暗号化通信 |
| `src/fonts.h`, `fonts/` | 画面用フォント（Antonio）とライセンス |

Wi-Fi なしの前の版は、ブランチ **v1.0** にあります（ページ左上の「main」を切り替え）。

## 注意

- 非公式ツールです。BLUETTI 社・M5Stack 社とは関係ありません。使用は自己責任でお願いします。
- 電力量・残量の値は、5秒ごとの読み取りから計算した目安です。

<a name="donate"></a>

## 寄付・サポート

このプロジェクトが役に立った方からの寄付を受け付けています（任意です）。日本国内の方は PayPay で送れます。

- PayPay アプリで「送る」→ 送金先の検索で PayPay ID **`xcygnus7641`** を入力して送金してください。

使っていただくだけでも大歓迎です。開発の継続の励みになります。

## クレジット

- 通信と暗号化の処理は [nicpottier/bluetti-esp32-controller](https://github.com/nicpottier/bluetti-esp32-controller)（MIT License、`LICENSE` を参照）を移植したものです。
- 画面・タッチ・電源は M5Stack 公式の M5Unified ライブラリ、Bluetooth は NimBLE-Arduino を使っています。
- 書き込みソフトは M5Stack の EasyLoader Packer（esptool 内蔵）で作成しています。
- フォント：Antonio（SIL Open Font License、`fonts/OFL-Antonio.txt`）
