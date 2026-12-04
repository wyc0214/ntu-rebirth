# 重生之我要奪回屬於我的學分

臺大校園實境解謎 · 躲貓貓第三組 final project

網站放在 `docs/`，用 GitHub Pages 發布（Settings → Pages → Branch: `main`，資料夾 `/docs`）。

## 資料夾

| 路徑 | 內容 |
| --- | --- |
| `docs/index.html`、`app.js`、`style.css` | 網站本體 |
| `docs/data.js` | 遊戲資料（自動產生，**不要手改**）。答案只存雜湊，每一關的內容都用前一關的答案加密 |
| `docs/images/` | 題目用的圖片，檔名清單見 `docs/images/README.md` |
| `content/game.toml` | **後台**：故事、題目、答案、學分全部在這裡。含明文答案，已被 `.gitignore` 排除，只留在本地 |
| `tools/build.py` | 把 `game.toml` 轉成 `docs/data.js` |
| `docs/sync.js`、`firestore.rules` | 組隊同步（見下方） |

## 改內容的流程

1. 改 `content/game.toml`（格式說明在檔案最上面）
2. 執行 `python3 tools/build.py`（需要 Python 3.11 以上）
   - 會檢查學分加總、有沒有衝堂、兩條線疊起來是不是 GRADUATE，並列出還缺的圖片
3. 打開 `docs/index.html` 預覽（直接用瀏覽器開檔案就可以）
4. 把 `docs/` 的變更 commit、push

## 後台

網址後面加 `?admin`，輸入 `game.toml` 裡的 `admin_password`，就能跳到任一關、讓兩條線直接到總圖、重置進度。只影響當下那支手機。

## 單機與組隊

- **正式網址**（`docs/index.html`）：目前是單機版，一支手機在上方切換魄線、靈魂線，進度存在這支手機的瀏覽器裡。
- **組隊測試網址**（`docs/beta/index.html`，網址後面加 `beta/`）：兩支手機各走一條線，即時同步。
  一支按「開始新遊戲」拿到六位數代碼，另一支按「加入隊伍」輸入代碼。進度和正式版分開存。
  測好之後，把 `docs/index.html` 加上 `<script>window.TEAM_MODE = true;</script>`（放在 `data.js` 前面）就會變成正式版。

組隊用的是 Firebase（專案 `ntu-rebirth`）：

| 檔案 | 內容 |
| --- | --- |
| `docs/sync.js` | 匿名登入、建立／加入隊伍、選路線、即時同步。Firebase 的 config 在這裡，本來就是公開的 |
| `firestore.rules` | Firestore 的安全規則，改了要貼到 Firebase 主控台 → Firestore → 規則，按「發布」 |

雲端只存解開的關卡金鑰、提示次數、結局，不存答案。後台在組隊中跳關，會同步到隊友的手機。
