#!/bin/bash

if [[ "$1" == "-h" || "$1" == "--help" ]]; then
    echo "Usage: $0 <base_folder>"
    echo "Creates the folder structure located at the base folder."
else
    mkdir -p $1/{exploits,inputs,credentials,tools_output,downloads,uploads}
fi
