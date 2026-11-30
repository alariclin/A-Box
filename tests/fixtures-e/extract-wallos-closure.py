#!/usr/bin/env python3
"""Extract a set of bash functions plus their transitive callees from install-main-copy.sh.

Usage: fx-extract-closure.py <install.sh> <out.sh> <func1> [func2 ...]
Function bodies run from the `name() {` line to the line just before the
next top-level definition (fx-lib.sh fx_extract_func rule), heredoc-aware
(a heredoc body may contain lines like `start() {` that are NOT
definitions) and one-line aware (`msg() { printf ...; }` counts too).
Callees are identifiers in command position in code lines (heredoc
bodies and comments stripped), so translation tables and prose never
pull in unrelated functions.
Output order is BFS order; bash resolves calls at run time, so order is
not load-bearing.
"""
import re
import sys


def parse_functions(lines):
    def_re = re.compile(r'^([A-Za-z_][A-Za-z0-9_]*)\(\) \{')
    heredoc_re = re.compile(r"(?<!<)<<(?!<)-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?")
    starts = []  # (line_idx, name, is_oneliner)
    heredoc_end = None
    for i, line in enumerate(lines):
        if heredoc_end is not None:
            if line.strip() == heredoc_end:
                heredoc_end = None
            continue
        m = def_re.match(line)
        if m:
            starts.append((i, m.group(1), line.rstrip().endswith('}')))
            continue
        hm = heredoc_re.search(line)
        if hm:
            heredoc_end = hm.group(1)
    funcs = {}
    for idx, (i, name, oneliner) in enumerate(starts):
        if oneliner:
            funcs[name] = [lines[i]]
            continue
        end = starts[idx + 1][0] - 1 if idx + 1 < len(starts) else len(lines) - 1
        funcs[name] = lines[i:end + 1]
    return funcs


def _code_lines(func_lines):
    """Yield code lines with heredoc bodies and comments removed."""
    heredoc_re = re.compile(r"(?<!<)<<(?!<)-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?")
    heredoc_end = None
    for line in func_lines:
        if heredoc_end is not None:
            if line.strip() == heredoc_end:
                heredoc_end = None
            continue
        if line.lstrip().startswith('#'):
            continue
        code = line.split(' #', 1)[0]
        hm = heredoc_re.search(code)
        if hm:
            heredoc_end = hm.group(1)
        yield code


def main():
    src_path, out_path, roots = sys.argv[1], sys.argv[2], sys.argv[3:]
    lines = open(src_path, encoding='utf-8', errors='replace').read().splitlines()
    funcs = parse_functions(lines)
    missing = [r for r in roots if r not in funcs]
    if missing:
        print('MISSING FUNCTIONS: %s' % ' '.join(missing), file=sys.stderr)
        return 2
    seen = []
    queue = list(roots)
    while queue:
        name = queue.pop(0)
        if name in seen:
            continue
        seen.append(name)
        cands = set()
        for line in _code_lines(funcs[name]):
            for m in re.finditer(r"(?:^|[\s;|&!()$`])([A-Za-z_][A-Za-z0-9_]{2,})(?=[\s;|)&]|$)", line):
                cands.add(m.group(1))
            for m in re.finditer(r"\$\(\s*([A-Za-z_][A-Za-z0-9_]{2,})", line):
                cands.add(m.group(1))
        for c in sorted(cands):
            if c in funcs and c not in seen and c not in queue:
                queue.append(c)
    with open(out_path, 'w', encoding='utf-8') as fh:
        fh.write('# Auto-extracted closure from %s (roots: %s)\n' % (src_path, ' '.join(roots)))
        fh.write('# Functions: %s\n' % ' '.join(seen))
        for name in seen:
            fh.write('\n'.join(funcs[name]) + '\n')
    print('extracted %d functions: %s' % (len(seen), ' '.join(seen)))
    return 0


if __name__ == '__main__':
    sys.exit(main())
