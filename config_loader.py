import json

def load_config(config_path):
    try:
        with open(config_path) as f:
            config = json.load(f)
        return config

    except FileNotFoundError:
        print(f"Error: {config_path} not found.")
        exit(1)

    except json.JSONDecodeError:
        print(f"Error: {config_path} is not valid JSON.")
        exit(1)