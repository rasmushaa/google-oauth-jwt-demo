#!/bin/bash

# Function to load environment variables from file
load_env() {
    echo "Loading environment variables from .env.api..."
    if [ -f .env.api ]; then
        # Read the .env.api file line by line
        while IFS= read -r line; do
            # Skip comments and empty lines
            [[ "$line" =~ ^#.*$ || -z "$line" ]] && continue
            # Export the variable
            export "$line"
            echo "$line" | sed 's/=.*/=***/'
        done < .env.api
    else
        echo ".env.api file not found."
        exit 1
    fi
}


load_env
uv run uvicorn api:app --reload --port 8081