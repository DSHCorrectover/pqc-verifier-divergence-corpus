#!/usr/bin/env python3
"""crosslib-gate.py — 跨库判定三必查强制闸门（2026-12-04 主人令，措辞为准）
跨库判定三必查：① 参数序（签名/消息/公钥位置）② 前置初始化（RandInit 类）
③ fixture 配对（sk/pk/sig 必须同源同种子）。任何一个没核过，判定结果不可采信。
用法: python3 tools/crosslib-gate.py <probe-dir-or-file> [--findings findings.json]
exit 0=PASS / exit≠0=禁止发布。已知坑库内置（当日三犯实证），持续追加。
"""
import re, sys, os, json, hashlib

# ── 已知坑库（每条=当日实证踩坑，新坑持续追加）──────────────────
API_TRAPS = {
    # 参数序陷阱：模式 → 正确语义说明
    r"ml_dsa\d+\.verify\(\s*msg\s*,":      "noble verify 是 (sig, msg, pk) 签名在前！当前写法 msg 在第一参=错位",
    r"\.verify\(\s*msg\s*,\s*sig\s*,\s*pk": "noble verify 是 (sig, msg, pk) 签名在前！",
    r"pk\.verify\(\s*msg\s*,\s*sig":        "py cryptography verify 是 (signature, data) 签名在前！",
    r"pk\.verify\(\s*data\s*,\s*sig":       "py cryptography verify 是 (signature, data) 签名在前！",
}
INIT_REQUIREMENTS = {
    # 使用以下调用 ⇒ 必须先出现的前置初始化（本行 grep 到前置才算过）
    r"CRYPT_ML_DSA_GenKey":        [r"CRYPT_EAL_RandInit"],
    r"CRYPT_ML_DSA_Sign":          [r"CRYPT_EAL_RandInit"],  # hedged sign 需要 DRBG（det 亦建议前置）
}
FIXTURE_PAIR_RULES = {
    # fixture 同源：发现文件必须声明种子来源；probe 内多 fixture 须有程序化配对验证
    "findings_requires_seed": r"(seed|种子|deterministic|sha256\(|keygen)",
    "probe_requires_paircheck": r"(derive|GetPubKey|roundtrip|same.?keypair|配对|from_public_bytes|public_bytes_raw)",
}

def scan_sources(root):
    """收集源码文本（.c/.mjs/.js/.py）"""
    texts = {}
    if os.path.isfile(root):
        files = [root]
    else:
        files = []
        for dp, _, fns in os.walk(root):
            if 'node_modules' in dp: continue
            for fn in fns:
                if fn.endswith(('.c', '.h', '.mjs', '.js', '.py')):
                    files.append(os.path.join(dp, fn))
    for f in files:
        try: texts[f] = open(f, encoding='utf-8', errors='ignore').read()
        except Exception: pass
    return texts

def check_param_order(texts, findings):
    errs = []
    all_src = "\n".join(texts.values())
    for pat, msg in API_TRAPS.items():
        for m in re.finditer(pat, all_src):
            # 排除正确写法所在行：若同一行符合"已修正模式"则跳过
            line_start = all_src.rfind('\n', 0, m.start())+1
            line = all_src[line_start: all_src.find('\n', m.end())]
            if re.search(r"verify\(\s*sig\b|verify\(\s*signature\b", line): continue
            errs.append(f"①参数序: {msg} | 行: {line.strip()[:90]}")
    # findings 里的 verify 调用记录也要查（json 文本含 noble verify(msg 格式）
    if findings:
        ft = json.dumps(findings, ensure_ascii=False)
        for pat, msg in API_TRAPS.items():
            if re.search(pat, ft):
                errs.append(f"①参数序(findings 记录内): {msg}")
    return errs

def check_init(texts):
    errs = []
    for f, src in texts.items():
        if not f.endswith('.c'): continue
        for pat, prereqs in INIT_REQUIREMENTS.items():
            if re.search(pat, src):
                for pr in prereqs:
                    if not re.search(pr, src):
                        errs.append(f"②前置初始化: {f} 使用了 {pat} 但缺 {pr}（当日 0x01010004 实证坑）")
    return errs

def check_fixtures(texts, findings):
    errs = []
    if findings is not None:
        ft = json.dumps(findings, ensure_ascii=False)
        if not re.search(FIXTURE_PAIR_RULES["findings_requires_seed"], ft):
            errs.append("③fixture配对: findings 未声明种子来源（sk/pk/sig 必须同源同种子，当日 /tmp 旧 fixture 配对失效实证坑）")
    all_src = "\n".join(texts.values())
    has_imported_key = re.search(r"SetPrvKey|import.*sk|readfile.*sk\.bin", all_src)
    has_verdict = re.search(r"verify|Verify", all_src)
    if has_imported_key and has_verdict and not re.search(FIXTURE_PAIR_RULES["probe_requires_paircheck"], all_src, re.I):
        errs.append("③fixture配对: probe 导入外部密钥做判定但无程序化配对验证（derive/GetPubKey/roundtrip/对比声明）")
    return errs

def main():
    args = sys.argv[1:]
    if not args:
        print(__doc__); sys.exit(2)
    root = args[0]
    findings = None
    if '--findings' in args:
        fp = args[args.index('--findings')+1]
        try: findings = json.load(open(fp, encoding='utf-8'))
        except Exception as e: print(f"FAIL: findings 不可读 {e}"); sys.exit(3)
    texts = scan_sources(root)
    if not texts:
        print("FAIL: 无可扫描源码"); sys.exit(3)
    errs = check_param_order(texts, findings) + check_init(texts) + check_fixtures(texts, findings)
    print(f"crosslib-gate: 扫描 {len(texts)} 源文件")
    if errs:
        for e in errs: print(f"  ✗ {e}")
        print(f"GATE: FAIL ({len(errs)}) — 判定结果不可采信，禁止发布")
        sys.exit(1)
    print("  ✓ ①参数序 ②前置初始化 ③fixture配对 全部核过")
    print("GATE: PASS")
    sys.exit(0)

if __name__ == '__main__':
    main()
