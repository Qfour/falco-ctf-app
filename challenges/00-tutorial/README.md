# 00 — はじめての Falco — 遊び方

**導入課題。** CTF の遊び方 — 提出・ヒント・進行の一連 — を、
安全な 1 コマンドで体験する。難易度の相場観 (trigger は易しい / evade は難しい) を
掴む練習も兼ねる。

## ゴール (operator view)

Falco ルール `Execution from /dev/shm` を発火させる。これはほかの課題の
`expectedRules` と重ならない実ルール (Falco 3.0.1) なので、他の課題を
巻き込んで auto-solve することはない。

## 想定解

```bash
echo 'echo hello from the tutorial' > /dev/shm/hello.sh
sh /dev/shm/hello.sh
```

`/dev/shm` (共有メモリ上の書込可能領域) 上のスクリプトを shell で実行すると、
condition `shell_procs and proc.args startswith "/dev/shm"` に一致して発火する。
安全な練習操作で実害はない。

## 遊び方 (チュートリアルモード)

- **trigger 課題** = あなたの操作で目標 Falco ルールを発火させると **自動で
  CLEARED** (提出フォーム不要)。この 00 も trigger。
- **evade 課題** = 目標ルールを **発火させずに** flag を回収し、**フォームから
  提出**する。禁止ルールが一度でも鳴ると **検知されたと判定され、やり直すまで
  提出できない**（時間が経っても自動的には解除されない）。
- **ヒント** は「気付き → 概要 → 解答」の 3 段階開示。詰まったら順に開く。
- **進行** は Journey UI がガイドする。

## Story との関係

この課題を採点に数えるか、どの Story に入れるかは、課題の文ではなく Story の
定義 (`stories/<id>/story.yaml`) が決める。operator 向けの事実は
`stories/README.md` の "Challenges outside a scored story"。

## 解説

- `/dev/shm` は tmpfs 上の書込可能領域で、コンテナ再起動をまたいで残ることも
  あるため、攻撃者が malware を置いて実行する隠し場所として悪用される。
- `/dev/shm` からの実行を見る検知の入門。ここで
  「Falco は *何を実行したか* だけでなく *どこから実行したか* も見る」ことを学ぶ。
