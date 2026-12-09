"""Run the repository's plain-function tests without pytest or installation."""

import inspect
import runpy
import sys
import traceback
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import SkipTest


def main() -> int:
    sys.dont_write_bytecode = True
    root = Path(__file__).resolve().parent
    sys.path.insert(0, str(root / "src"))
    passed = failed = skipped = 0

    for path in sorted((root / "tests").glob("test_*.py")):
        try:
            namespace = runpy.run_path(str(path))
        except (Exception, SystemExit):
            failed += 1
            print(f"FAIL {path.name} (loading test file)", file=sys.stderr, flush=True)
            traceback.print_exc()
            continue

        for name, test in sorted(namespace.items()):
            if not name.startswith("test_") or not inspect.isfunction(test):
                continue
            label = f"{path.name}::{name}"
            try:
                if "tmp_path" in inspect.signature(test).parameters:
                    with TemporaryDirectory(prefix="harnesslock-test-") as directory:
                        test(tmp_path=Path(directory))
                else:
                    test()
            except SkipTest as error:
                skipped += 1
                print(f"SKIP {label} ({error})")
            except (Exception, SystemExit):
                failed += 1
                print(f"FAIL {label}", file=sys.stderr, flush=True)
                traceback.print_exc()
            else:
                passed += 1

    total = passed + failed + skipped
    print(f"TOTAL {total}  PASSED {passed}  FAILED {failed}  SKIPPED {skipped}")
    return int(failed > 0 or total == 0)


if __name__ == "__main__":
    sys.exit(main())
