#!/bin/bash

# Check if a directory is provided, default to current directory
DIR="${1:-.}"
OUTPUT_FILE="${2:-directory_contents.log}"

# Ensure the directory exists
if [ ! -d "$DIR" ]; then
    echo "Error: Directory '$DIR' does not exist."
    exit 1
fi

# Initialize the output file
echo "Directory Structure and File Contents for: $DIR" > "$OUTPUT_FILE"
echo "Generated on: $(date)" >> "$OUTPUT_FILE"
echo "===========================================" >> "$OUTPUT_FILE"
echo "" >> "$OUTPUT_FILE"

# Append the tree structure
echo "Directory Structure:" >> "$OUTPUT_FILE"
tree -a --noreport "$DIR" >> "$OUTPUT_FILE"
echo "" >> "$OUTPUT_FILE"
echo "===========================================" >> "$OUTPUT_FILE"
echo "" >> "$OUTPUT_FILE"

# Append the contents of each file
echo "File Contents:" >> "$OUTPUT_FILE"
echo "" >> "$OUTPUT_FILE"

# Use find to locate all files and exclude directories
find "$DIR" -type f -not -path '*/\.*' -print0 | while IFS= read -r -d $'\0' file; do
    echo "File: $file" >> "$OUTPUT_FILE"
    echo "----------------------------------------" >> "$OUTPUT_FILE"
    if [ -r "$file" ]; then
        # Check if the file is a text file
        if file "$file" | grep -q "text"; then
            cat "$file" >> "$OUTPUT_FILE"
        else
            echo "(Binary file, content not displayed)" >> "$OUTPUT_FILE"
        fi
    else
        echo "(File not readable)" >> "$OUTPUT_FILE"
    fi
    echo "" >> "$OUTPUT_FILE"
    echo "===========================================" >> "$OUTPUT_FILE"
    echo "" >> "$OUTPUT_FILE"
done

echo "Log file generated: $OUTPUT_FILE"
