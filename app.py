import json
import os 
from flask import Flask, render_template, request
from markupsafe import Markup

app = Flask(__name__, template_folder='templates')


def check_for_wildcards(statement):
    """Checks for dangerous wildcard use in Action and Resource."""
    findings = []
    actions = statement.get('Action', [])
    resources = statement.get('Resource', [])
    effect = statement.get('Effect', 'Allow')
    
    # Skip checks if Effect is Deny, as Deny is restrictive
    if effect.lower() == 'deny':
        return []

    # Check for Action: "*"
    if '*' in actions or (isinstance(actions, list) and any(a == '*' for a in actions)):
        # Exclude common safe read-only wildcard actions
        if not any(a.endswith(':List*') or a.endswith(':Describe*') for a in actions):
            findings.append("CRITICAL DANGER: Action wildcard ('*') found. Allows any action if Resource is unconstrained.")
    
    # Check for Resource: "*"
    if '*' in resources or (isinstance(resources, list) and any(r == '*' for r in resources)):
        # High danger if full wildcard action is present
        if any('*' in a for a in actions) or actions == ['*']:
            findings.append("CRITICAL DANGER: Resource wildcard ('*') combined with wide actions is highly permissive.")
        else:
            findings.append("HIGH WARNING: Resource wildcard ('*') found. Constrain access where possible.")
    
    return findings

def analyze_policy(policy_json):
    """Orchestrates all security checks on the policy."""
    results = []
    
    if not isinstance(policy_json, dict):
        return False, [{'sid': 'N/A', 'findings': ['Invalid JSON policy structure: Policy must be a dictionary.']}]

    statements = policy_json.get('Statement', [])
    if not isinstance(statements, list):
        statements = [statements]

    for statement in statements:
        sid = statement.get('Sid', 'NoSid')
        
        # Aggregate findings from all security checks
        statement_findings = check_for_wildcards(statement) 
        # Add calls to your other security functions here if you create them
        
        if statement_findings:
            results.append({
                'sid': sid,
                'findings': statement_findings
            })
            
    return True, results

def format_findings_html(success, findings):

    if not success:
        error_detail = findings[0]['findings'][0] if findings and findings[0].get('findings') else "An unknown error occurred."
        return f'<div class="error-message">❌ ANALYSIS FAILED: {error_detail}</div>'

    if not findings:
        return '<div class="safe-message">✅ POLICY SAFE: No high-risk issues detected.</div>'
    
    html = '<div class="results-box">'
    html += '<h3 style="color: #dc3545;">🚨 DANGER & WARNING FINDINGS:</h3>'
    
    for item in findings:
        html += f'<h4>Statement ID: <code>{item["sid"]}</code></h4>'
        html += '<ul>'
        
        for finding in item['findings']:
            if 'CRITICAL' in finding:
                class_name = 'finding-critical' # Maps to Deep Red
            elif 'HIGH' in finding:
                class_name = 'finding-high'     # Maps to Yellow/Amber
            else:
                class_name = ''
            
            html += f'<li class="{class_name}"><strong>{finding}</strong></li>'
        html += '</ul>'
        
    html += '</div>'
    
    return Markup(html)

# --- FLASK ROUTES ---

@app.route('/', methods=['GET', 'POST'])
def index():
    result = None
    if request.method == 'POST':
        policy_input = request.form.get('policy_input', '')
        
        try:
            policy_json = json.loads(policy_input)
            success, findings = analyze_policy(policy_json)
        except json.JSONDecodeError as e:
            success = False
            findings = [{'sid': 'N/A', 'findings': [f'JSON Parsing Error: {e}']}]
        except Exception as e:
            success = False
            findings = [{'sid': 'N/A', 'findings': [f'Internal Error: {e}']}]
            
        result = format_findings_html(success, findings)
        
    return render_template('index.html', result=result)


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port, debug=False)
