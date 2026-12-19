#!/usr/bin/env bash

set -euo pipefail

# Find all .md files recursively and convert each to PDF
find . -type f -name "*.md" | while read -r md_file; do
    dir_path="$(dirname "$md_file")"
    base_name="$(basename "$md_file" .md)"
    pdf_path="$dir_path/$base_name.pdf"

    echo "Converting: $md_file -> $pdf_path"
    pandoc --wrap=preserve "$md_file" -o "$pdf_path" --pdf-engine=xelatex
done
