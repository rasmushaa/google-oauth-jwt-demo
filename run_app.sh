#!/bin/bash

# Function to load environment variables from file
load_env() {
    echo "Loading environment variables from .env.app..."
    if [ -f .env.app ]; then
        # Read the .env.app file line by line
        while IFS= read -r line; do
            # Skip comments and empty lines
            [[ "$line" =~ ^#.*$ || -z "$line" ]] && continue
            # Export the variable
            export "$line"
            echo "$line" | sed 's/=.*/=***/'
        done < .env.app
    else
        echo ".env.app file not found."
        exit 1
    fi
}


load_env
uv run streamlit run app.py --server.port 8080