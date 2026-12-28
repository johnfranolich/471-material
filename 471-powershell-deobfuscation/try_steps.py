#!/usr/bin/env python3
"""Decode one sample by hand, one step at a time, and print the text after each step.

Example: try_steps.py 09_xor xor_char_codes:0x3F minusone
"""
import argparse
import sys
from pathlib import Path

import lab_tools
from lab_tools import ToolError

SAMPLES = Path(__file__).resolve().parent / "samples"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("sample", choices=sorted(p.stem for p in SAMPLES.glob("*.ps1")), metavar="sample",
                        help="sample name, such as 04_reverse")
    parser.add_argument("steps", nargs="*",
                        help="minusone, or one of:\n" + "\n".join(lab_tools.RECIPES) +
                             "\nGive an XOR key after a colon.")
    args = parser.parse_args(argv)
    text = (SAMPLES / f"{args.sample}.ps1").read_text(encoding="utf-8")
    print(f"--- {args.sample} ---\n{text.rstrip()}")
    chef = None
    try:
        for number, step in enumerate(args.steps, 1):
            name, _, key = step.partition(":")
            if name == "minusone":
                text = lab_tools.run_minusone(text)
            else:
                if name not in lab_tools.RECIPES:
                    raise ToolError(f"unknown step {name}. Use minusone or: " + ", ".join(lab_tools.RECIPES))
                chef = chef or lab_tools.CyberChef()
                text = lab_tools.decode(chef, lab_tools.select(text, name), name, key or None)
            print(f"\n--- step {number}: {step} ---\n{text.strip()}")
    except ToolError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        if chef:
            chef.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
