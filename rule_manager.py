#!/usr/bin/env python3
"""
Rule Manager - Add/remove rules easily
"""

import json
import sys

def print_menu():
    print("\n=== Firewall Rule Manager ===")
    print("1. View current rules")
    print("2. Add a new rule")
    print("3. Remove a rule")
    print("4. Test a rule")
    print("5. Exit")
    return input("\nSelect option (1-5): ")

def load_rules(filename):
    try:
        with open(filename, 'r') as f:
            return json.load(f)
    except:
        return {"rules": []}

def save_rules(filename, data):
    with open(filename, 'w') as f:
        json.dump(data, f, indent=2)

def view_rules():
    print("\n--- GENERAL RULES ---")
    general = load_rules("rules.json")
    for i, rule in enumerate(general['rules'], 1):
        print(f"{i}. {rule.get('name', 'Unnamed')}: {rule}")
    
    print("\n--- WEB RULES ---")
    web = load_rules("web_rules.json")
    for i, rule in enumerate(web['rules'], 1):
        print(f"{i}. {rule.get('name', 'Unnamed')}: {rule}")

def add_rule():
    print("\nAdd to which rule set?")
    print("1. General rules (IP/Port blocking)")
    print("2. Web rules (Domain/Keyword blocking)")
    choice = input("Choice (1-2): ")
    
    filename = "rules.json" if choice == "1" else "web_rules.json"
    rules = load_rules(filename)
    
    print("\nCreating new rule...")
    name = input("Rule name: ")
    
    if choice == "1":
        # General rule
        rule_type = input("Type (ip/port/protocol): ")
        value = input(f"Value (IP/port/protocol name): ")
        action = input("Action (allow/block): ")
        reason = input("Reason: ")
        
        new_rule = {
            "name": name,
            "action": action,
            "type": rule_type,
            "value": int(value) if rule_type == "port" else value,
            "reason": reason
        }
        
        if rule_type == "port":
            new_rule["protocol"] = input("Protocol (tcp/udp): ")
            
    else:
        # Web rule
        rule_type = input("Type (domain/keyword): ")
        value = input(f"Value (domain name or keyword): ")
        action = input("Action (allow/block): ")
        reason = input("Reason: ")
        
        new_rule = {
            "name": name,
            "action": action,
            "type": rule_type,
            "value": value.lower(),
            "reason": reason
        }
    
    rules['rules'].append(new_rule)
    save_rules(filename, rules)
    print(f"[✓] Rule '{name}' added to {filename}")

def main():
    print("Firewall Rule Manager")
    print("Manage your firewall rules easily")
    
    while True:
        choice = print_menu()
        
        if choice == "1":
            view_rules()
        elif choice == "2":
            add_rule()
        elif choice == "3":
            print("Remove rule - Coming soon!")
        elif choice == "4":
            print("Test rule - Coming soon!")
        elif choice == "5":
            print("Goodbye!")
            break
        else:
            print("Invalid choice!")

if __name__ == "__main__":
    main()