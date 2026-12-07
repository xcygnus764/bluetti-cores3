# BLUETTI コントローラー（M5Stack CoreS3 版・Wi-Fi / Siri 対応）

> この版は Wi-Fi 経由の操作（iPhone の Siri ショートカット、スマホのブラウザ）を追加した試作版です。
> Wi-Fi は初期状態ではオフです。設定と使い方は PDF の13章（要点は `WIFI.md`）を見てください。
> Wi-Fi なしの前の版は、GitHub のページ左上の「main」を **v1.0** に切り替えて「Code → Download ZIP」でダウンロードできます。

BLUETTI のポータブル電源に Bluetooth で直接つなぎ、残量・入出力・電力量を表示して、
AC / DC 出力をタッチで切り替えるファームウェアです。最大4台まで登録して同時に接続できます。

**詳しい手順と使い方は、同梱の `BLUETTI-CoreS3-guide.pdf` を見てください。**
（開発環境のセットアップ、書き込み、操作方法、困ったときの対処をまとめています）

## 動作確認済み

- 本体：M5Stack CoreS3（標準版）
- ポータブル電源：BLUETTI AORA300（Elite 300）、AORA10
- PC：Windows 11 ＋ VS Code ＋ PlatformIO

同じ世代（暗号化 V2 プロトコル）の他の機種でも動く可能性がありますが、未確認です。

## 書き込みの要点

1. VS Code に拡張機能「PlatformIO IDE」を入れる
2. このフォルダー（`platformio.ini` がある階層）を VS Code で開く
3. 画面下の「✓」でビルド →「→」で書き込み
4. 書き込めないときは、CoreS3 のリセットボタンを約3秒長押ししてから、もう一度「→」

## フォルダー構成

| パス | 内容 |
|---|---|
| `platformio.ini` | ビルド設定（ボード、ライブラリ） |
| `src/main.cpp` | 本体プログラム（画面・タッチ・Bluetooth・電力量計算） |
| `src/bluetti_crypto.*` | BLUETTI の暗号化通信 |
| `src/fonts.h` | 画面用フォント（Antonio） |
| `fonts/` | フォントの元ファイルとライセンス |

## 注意

- 非公式ツールです。BLUETTI 社とは関係ありません。使用は自己責任でお願いします。
- 電力量・残量の値は、5秒ごとの読み取りから計算した目安です。

## クレジット

- 通信と暗号化の処理は [nicpottier/bluetti-esp32-controller](https://github.com/nicpottier/bluetti-esp32-controller)（MIT License、`LICENSE` を参照）を移植したものです。
- 画面・タッチ・電源は M5Stack 公式の M5Unified ライブラリ、Bluetooth は NimBLE-Arduino を使っています。
- フォント：Antonio（SIL Open Font License、`fonts/OFL-Antonio.txt`）
