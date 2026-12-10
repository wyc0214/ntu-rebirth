#!/usr/bin/env python3
"""把 content/game.toml 轉成網站用的 docs/data.js。

用法：
    python3 tools/build.py            # 產生 docs/data.js 並印出檢查報告
    python3 tools/build.py --check    # 只檢查，不寫檔

做的事：
  1. 檢查每條線有 9 個點、每門課的學期與上課時間格式、同一學期有沒有衝堂
  2. 把答案正規化後做 SHA-256 雜湊，並把每一關「解開之後才看得到的內容」
     （成功訊息、學分、下一關題目）用該關答案導出的金鑰加密。
     所以看網站原始碼只看得到第一道謎題，後面每一關都要先解出前一關才打得開。
  3. 印出兩條線課表疊合後的樣子，確認拼得出字
  4. 列出內容用到、但 docs/images/ 裡還沒有的圖片
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sys
import unicodedata
from pathlib import Path

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover
    try:
        import tomli as tomllib  # type: ignore
    except ModuleNotFoundError:
        sys.exit("需要 Python 3.11 以上，或先執行：pip install tomli")

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "content" / "game.toml"
OUT = ROOT / "docs" / "data.js"
IMG_DIR = ROOT / "docs" / "images"

SEMS = ["大一上", "大一下", "大二上", "大二下", "大三上", "大三下", "大四上", "大四下"]
DAYS = "一二三四五"
PERIODS = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "A"]
LINES = ["pho", "hun"]
IMG_RE = re.compile(r"!\[[^\]]*\]\(([^)\s]+)\)")

errors: list[str] = []
warnings: list[str] = []


# ---------------------------------------------------------------- answers
def normalize(text: str) -> str:
    """全形轉半形、轉大寫、只留文字與數字。網站 app.js 的 normalize() 必須和這裡一致。"""
    text = unicodedata.normalize("NFKC", str(text)).upper()
    return "".join(ch for ch in text if unicodedata.category(ch)[0] in "LN")


def digest(salt: str, text: str) -> str:
    return hashlib.sha256(f"{salt}\n{normalize(text)}".encode("utf-8")).hexdigest()


def hashes(salt: str, answers, where: str) -> list[str]:
    if not answers:
        errors.append(f"{where}：沒有答案")
        return []
    out = []
    for a in answers:
        if not normalize(a):
            errors.append(f"{where}：答案「{a}」正規化後是空的")
            continue
        out.append(digest(salt, a))
    return sorted(set(out))


# ---------------------------------------------------------------- lock & seal
# 每一關有一把隨機的內容金鑰 CK。每個可接受的答案 a 都存一份 CK XOR KDF(a)，
# 輸入正確答案就能還原 CK，再用 CK 解開這一關的內容盒。網站 app.js 的解法必須和這裡一致。
SALT = ""
SEED = ""  # 只存在本地（鹽 + 後台密碼），用來產生固定的關卡金鑰


def kdf(text: str) -> bytes:
    return hashlib.sha256(f"{SALT}\nKEY\n{normalize(text)}".encode("utf-8")).digest()


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def keystream(ck: bytes, n: int) -> bytes:
    out = bytearray()
    j = 0
    while len(out) < n:
        out += hashlib.sha256(ck + j.to_bytes(4, "big")).digest()
        j += 1
    return bytes(out[:n])


def seal(ck: bytes, obj) -> str:
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return base64.b64encode(xor(raw, keystream(ck, len(raw)))).decode("ascii")


def lock(answers, where: str):
    """回傳 (CK, [{h: 驗證雜湊, w: 包好的金鑰}])"""
    # 金鑰由本地的 SEED 和關卡名稱決定：同一份內容重新 build，金鑰不變，玩家手機上的進度不會失效
    ck = hashlib.sha256(f"{SALT}\nCK\n{SEED}\n{where}".encode("utf-8")).digest()
    seen, entries = set(), []
    for a in answers or []:
        n = normalize(a)
        if not n:
            errors.append(f"{where}：答案「{a}」正規化後是空的")
            continue
        if n in seen:
            continue
        seen.add(n)
        entries.append({"h": digest(SALT, a), "w": xor(ck, kdf(a)).hex()})
    if not entries:
        errors.append(f"{where}：沒有答案")
    return ck, entries


# ---------------------------------------------------------------- courses
def parse_time(spec: str, where: str):
    """「三 2–3、四 1–2」→ [[2, 1, 2], [3, 0, 1]]（星期 0–4，節次索引 0–10，含頭尾）"""
    slots = []
    for part in re.split(r"[、,，]", spec):
        part = part.strip()
        m = re.fullmatch(r"([一二三四五])\s*([0-9]{1,2}|A)(?:\s*[–\-~～]\s*([0-9]{1,2}|A))?", part)
        if not m:
            errors.append(f"{where}：看不懂上課時間「{part}」")
            continue
        day = DAYS.index(m.group(1))
        a = PERIODS.index(m.group(2)) if m.group(2) in PERIODS else None
        b = PERIODS.index(m.group(3)) if m.group(3) in PERIODS else a if m.group(3) is None else None
        if a is None or b is None or b < a:
            errors.append(f"{where}：節次「{part}」不合理")
            continue
        slots.append([day, a, b])
    return slots


def course_cells(slots):
    return {(d, p) for d, a, b in slots for p in range(a, b + 1)}


# ---------------------------------------------------------------- slip
def build_slip(slip: str):
    cells, letters = [], ""
    for ch in slip:
        if ch == " ":
            cells.append({"gap": True})
        elif ch.isascii() and ch.isalpha():
            cells.append({"n": ord(ch.upper()) - 64})
            letters += ch.upper()
        else:
            cells.append({"fixed": ch})
    return cells, letters


# ---------------------------------------------------------------- main
def main() -> int:
    global SALT, SEED
    check_only = "--check" in sys.argv
    data = tomllib.loads(SRC.read_text(encoding="utf-8"))
    meta = data["meta"]
    SALT = salt = meta["salt"]
    SEED = f"{salt}\n{meta['admin_password']}"

    # ------------------------------------------------------------ lines
    lines = {}
    for key in LINES:
        ln = data["lines"][key]
        if len(ln.get("regions", [])) != 3:
            errors.append(f"lines.{key}：regions 要剛好 3 個")
        lines[key] = {k: ln[k] for k in ("name", "full", "area", "desc", "regions")}

    # ------------------------------------------------------------ points
    by_line: dict[str, dict[int, dict]] = {k: {} for k in LINES}
    images: set[str] = set()
    grid = {k: {s: {} for s in range(8)} for k in LINES}  # line -> sem -> cell -> course
    credit_sum = {k: 0 for k in LINES}

    for raw in data["point"]:
        pid = raw.get("id", "?")
        line = raw.get("line")
        step = raw.get("step")
        if line not in LINES:
            errors.append(f"{pid}：line 要是 pho 或 hun")
            continue
        if not isinstance(step, int) or not 1 <= step <= 9:
            errors.append(f"{pid}：step 要是 1–9")
            continue
        if step in by_line[line]:
            errors.append(f"{pid}：和 {by_line[line][step]['id']} 的 step 重複")

        courses = []
        for c in raw.get("courses", []):
            where = f"{pid}「{c.get('name')}」"
            if c.get("sem") not in SEMS:
                errors.append(f"{where}：學期「{c.get('sem')}」不在 {SEMS}")
                continue
            s = SEMS.index(c["sem"])
            slots = parse_time(c.get("time", ""), where)
            for cell in course_cells(slots):
                other = grid[line][s].get(cell)
                if other:
                    errors.append(f"{where}：和「{other}」衝堂（{c['sem']} 星期{DAYS[cell[0]]} 第{PERIODS[cell[1]]}節）")
                grid[line][s][cell] = c["name"]
            credit_sum[line] += int(c.get("credits", 0))
            courses.append({"n": c["name"], "c": int(c.get("credits", 0)), "s": s, "t": c["time"], "slots": slots})
        if not courses:
            warnings.append(f"{pid}：沒有設定課程")
        for field in ("story", "puzzle", "success"):
            images.update(IMG_RE.findall(raw.get(field, "") or ""))
        for h in raw.get("hints", []) or []:  # 提示裡也可以放圖
            images.update(IMG_RE.findall(h))
        parts = []
        for i, part in enumerate(raw.get("parts", []) or []):
            if not (part.get("body") or "").strip():
                errors.append(f"{pid}：第 {i + 1} 個分頁沒有內容")
            images.update(IMG_RE.findall(part.get("body", "") or ""))
            parts.append({"title": part.get("title") or f"第 {i + 1} 部分",
                          "body": (part.get("body") or "").strip(),
                          "hints": part.get("hints", [])})
        if raw.get("keyboard") not in (None, "decimal", "numeric", "text"):
            errors.append(f"{pid}：keyboard 只能是 decimal、numeric 或 text")

        ck, ans = lock(raw.get("answers"), pid)
        by_line[line][step] = {
            "id": pid, "ck": ck, "courses": courses,
            "success": (raw.get("success") or "").strip(),
            "content": {
                "id": pid, "line": line, "step": step, "region": (step - 1) // 3,
                "title": raw.get("title", ""),
                "hideTitle": bool(raw.get("hide_title", False)),
                "story": raw.get("story", "").strip(),
                "puzzle": raw.get("puzzle", "").strip(),
                "parts": parts,
                "hints": raw.get("hints", []),
                "placeholder": raw.get("placeholder", ""),
                "keyboard": raw.get("keyboard", ""),
                "ans": ans,
                "eggs": [{"h": [digest(salt, a) for a in e.get("answers", [])], "text": e.get("text", "")}
                         for e in raw.get("eggs", [])],
            },
        }

    for key in LINES:
        missing = [s for s in range(1, 10) if s not in by_line[key]]
        if missing:
            errors.append(f"{lines[key]['full']} 缺少 step {missing}")

    # ------------------------------------------------------------ final（總圖）
    fin = data["final"]
    ck_overlap, overlap_ans = lock(fin["overlap_answers"], "final.overlap_answers")
    ck_final, final_ans = lock(fin["final_answers"], "final.final_answers")
    library = {  # 放在每條線第 9 關的盒子裡：抵達總圖後才看得到
        "arrive": fin["arrive"].strip(),
        "overlapTitle": fin["overlap_title"],
        "overlapStory": fin["overlap_story"].strip(),
        "overlapAns": overlap_ans,
        "overlapHints": fin.get("overlap_hints", []),
        "finalAns": final_ans,
    }
    for field in ("overlap_hints", "final_hints"):
        v = fin.get(field, [])
        if not (isinstance(v, list) and all(isinstance(x, str) and x.strip() for x in v)):
            errors.append(f"final.{field} 要是一串文字")
    for field in ("arrive", "overlap_story", "merged", "ending_full", "ending_single"):
        images.update(IMG_RE.findall(fin.get(field, "")))

    # ------------------------------------------------------------ first puzzle
    first = data["first"]
    cells, letters = build_slip(first["slip"])
    ck_first, first_ans = lock([letters], "first.slip")
    for field in ("intro", "puzzle", "after", "choose"):
        images.update(IMG_RE.findall(first.get(field, "")))
    images.update(IMG_RE.findall(data["prologue"]["text"]))

    # ------------------------------------------------------------ boxes
    boxes, keys = {}, {}
    if not errors:
        boxes["first"] = seal(ck_first, {
            "gateTitle": first.get("gate_title", ""),
            "after": first.get("after", "").strip(),
            "chooseTitle": first.get("choose_title", ""),
            "choose": first.get("choose", "").strip(),
            "start": {k: by_line[k][1]["content"] for k in LINES},
        })
        keys["first"] = ck_first.hex()
        for key in LINES:
            for step in range(1, 10):
                pt = by_line[key][step]
                payload = {"success": pt["success"], "courses": pt["courses"],
                           "next": by_line[key][step + 1]["content"] if step < 9 else None}
                if step == 9:
                    payload["library"] = library
                boxes[pt["id"]] = seal(pt["ck"], payload)
                keys[pt["id"]] = pt["ck"].hex()
        boxes["overlap"] = seal(ck_overlap, {"merged": fin["merged"].strip(),
                                            "finalHints": fin.get("final_hints", [])})
        keys["overlap"] = ck_overlap.hex()
        boxes["final"] = seal(ck_final, {
            "fullTitle": fin["ending_full_title"], "full": fin["ending_full"].strip(),
            "singleTitle": fin["ending_single_title"], "single": fin["ending_single"].strip(),
            "word": fin["final_answers"][0],  # 畢業動畫：每學期底下浮出的字母
        })
        keys["final"] = ck_final.hex()
        # 後台：用後台密碼打開，裡面是所有關卡的金鑰，可以跳關
        ck_admin, admin_ans = lock(["ADMIN" + str(meta["admin_password"])], "meta.admin_password")
        boxes["admin"] = seal(ck_admin, keys)

    score_raw = data.get("score", {})
    score = {
        "limit": score_raw.get("limit_minutes", 120),
        "graduate": score_raw.get("graduate", 1500),
        "merged": score_raw.get("merged", 500),
        "perMinute": score_raw.get("per_minute", 10),
        "perHint": score_raw.get("per_hint", 0),
    }
    for k, v in score.items():
        if not isinstance(v, int) or v < 0:
            errors.append(f"[score] 的 {k} 要是 0 以上的整數，現在是 {v!r}")

    game = {
        "version": 2,
        "meta": {"title": meta["title"], "subtitle": meta.get("subtitle", ""), "salt": salt},
        "score": score,
        "sems": SEMS,
        "periods": PERIODS,
        "lines": lines,
        "order": {k: [by_line[k][s]["id"] for s in range(1, 10) if s in by_line[k]] for k in LINES},
        "prologue": {"title": data["prologue"]["title"], "text": data["prologue"]["text"].strip()},
        "first": {
            "title": first.get("title", ""),
            "intro": first.get("intro", "").strip(),
            "puzzle": first.get("puzzle", "").strip(),
            "hints": first.get("hints", []),
            "cells": cells,
            "ans": first_ans,
        },
        "admin": admin_ans if not errors else [],
        "boxes": boxes,
    }

    # ------------------------------------------------------------ report
    print("== 學分 ==")
    for key in LINES:
        by_region = [0, 0, 0]
        for step, pt in by_line[key].items():
            by_region[(step - 1) // 3] += sum(c["c"] for c in pt["courses"])
        print(f"  {lines[key]['full']}：{credit_sum[key]} 學分（三區 {by_region}）")

    print("\n== 兩條線同一時段都有課的格子（應該拼出 GRADUATE）==")
    print("     " + "  ".join(f"{s[:3]:<5}" for s in SEMS))
    for p in range(len(PERIODS)):
        row = []
        for s in range(8):
            both = grid["pho"][s].keys() & grid["hun"][s].keys()
            row.append("".join("█" if (d, p) in both else "·" for d in range(5)))
        print(f"  {PERIODS[p]:>2} " + "  ".join(row))

    have = {f.name for f in IMG_DIR.glob("*")} if IMG_DIR.exists() else set()
    need = sorted(images)
    missing_imgs = [f for f in need if f not in have]
    print(f"\n== 圖片：用到 {len(need)} 張，docs/images/ 裡還缺 {len(missing_imgs)} 張 ==")
    if missing_imgs:
        print("  " + "、".join(missing_imgs))

    for w in warnings:
        print(f"⚠ {w}")
    if errors:
        print("\n✗ 有錯誤，沒有寫檔：")
        for e in errors:
            print(f"  - {e}")
        return 1

    if not check_only:
        OUT.parent.mkdir(parents=True, exist_ok=True)
        OUT.write_text(
            "// 由 tools/build.py 自動產生，請改 content/game.toml 後重新 build，不要直接改這個檔案。\n"
            "window.GAME = " + json.dumps(game, ensure_ascii=False, indent=1) + ";\n",
            encoding="utf-8",
        )
        print(f"\n✓ 已寫入 {OUT.relative_to(ROOT)}")
    else:
        print("\n✓ 檢查通過")
    return 0


if __name__ == "__main__":
    sys.exit(main())
