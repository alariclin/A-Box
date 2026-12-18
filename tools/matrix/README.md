# Three-machine matrix scaffold

Canonical home for the S1 / S2 / Osaka release-matrix test legs.
Previously each release copied per-machine variants under
`~/workspace/finalcheck/<version>/`, and the copies drifted (the
S1/Osaka `live_cn.py` ignored its `on|off` argument and always judged
as "on", failing the off leg on 2026-12-17). Keep one parameterised
copy here; per-machine differences go through environment variables,
never through forked files.

## live_cn.py

cn-block live-traffic leg. Phase argument is required:

```
ABOX_MATRIX_BASE=$BASE python3 tools/matrix/live_cn.py on
ABOX_MATRIX_BASE=$BASE python3 tools/matrix/live_cn.py off
```

Optional env: `ABOX_MATRIX_SS_PORT`, `ABOX_MATRIX_SOCKS_PORT`
(use high ports >40000 on shared/live hosts), `ABOX_MATRIX_XRAY`,
`ABOX_MATRIX_SING_BOX`. Expects `$ABOX_MATRIX_BASE/sb-root/` sandbox
root and `$ABOX_MATRIX_BASE/sing-box` from the matrix package.

Regression fixture (argument handling):

```
python3 tools/matrix/test_live_cn_args.py
```

Other legs (leg1/repro/special/live_*) still live in the per-release
finalcheck packages; migrate them here the same way when next touched,
parameterising base dir and ports instead of copying per machine.
