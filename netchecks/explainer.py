import json

def load_fallback_explanations(filepath="netchecks/explanations.json"):
    with open(filepath, "r", encoding="utf-8") as f:
        return json.load(f)

# need to write llm calls, this is only the fallback for now