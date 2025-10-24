import json
import os 

#DANGEROUS ACTIONS 
DANGEROUS_ACTIONS = [
    "iam:createaccesskey", # THIS ALLOWS CREATING NEW CREDENTIALS 
    "iam:createuser", # ALLOWS CREATING NEW IDENTITIES 
    "iam:delete", #THIS INCLUDES ANY DELETE ACTIONS SUCH AS DELETEBUCKET ETC
    "s3:putobject",# ALLOWS PUTTING TO S3 BUCKET (DATA)
    "ec2:stopinstances",# IT CAN STOP INSTANCES HIGH POWER 
    "s3:deleteobject"# ALLOWS DATA DELETION
]

PRIVILEGE_ESCALATION_ACTIONS = [
    "iam:passrole",
    "iam:updateassumerolepolicy",
    "s3:putbucketpolicy",
    "lambda:updatefunctionconfiguration"
]

# THIS IS THE FIRST FUNCTION IT WILL CHECK FOR WILDCARDS(*)

# PRINCIPAL ->  The Principal is the person or service making the request.It tells AWS who is allowed or denied access to a resource.

# ACTION ->  action mean The Action describes what the Principal can do.

# RESOURCE -> resource mean on which aws resource does this permission applies to 

def check_for_wildcards(statement):
    # we will check for * in resource , action or principal 
    findings = []

    #first check for resource 
    resource = statement.get('Resource')

    if statement.get('Effect') == 'Allow' and (resource == '*' or(isinstance(resource,list)and '*' in resource)):
        findings.append("CRITICAL DANGER FULL RESOURCE WILDCARD ('*') FOUND WITH ALLOW WHICH GRANTS PERMISSION ACROSS ALL RESOURCES")

    #Second check for action 
    action = statement.get('Action')

    #we will check if the action ends with *
    if statement.get('Effect') =='Allow' and (action == '*' or (isinstance(action,list)and any(a.endswith('*')for a in action))):
        findings.append("HIGH DANGER ACTION WILDCARD ('*' OR 'SERVICE:*') FOUND WITH ALLOW. REVIEW THIS ASAP TO ENSURE THE LEAST PRIVILEGE IS APPLIED ")

    #Third we check for principal 
    principal = statement.get('Principal')
    if statement.get('Effect') == 'Allow' and principal == '*':
        findings.append("CRITICAL DANGER PRINCIPAL WILDCARD FOUND THIS POLICY MAY GRANT PUBLIC ACCESS IF ATTACHED TO A RESOURCE LIKE AN S3 BUCKET OR SNS TOPIC ")

    return findings

def check_for_dangerous_actions(statement):
    # Checks for specific, high-risk actions being explicitly allowed.
    findings = []
    
    if statement.get('Effect') == 'Allow':
        action = statement.get('Action')
        
        # Ensure action is iterable, converting single string to list
        actions_to_check = [action] if isinstance(action, str) else (action if isinstance(action, list) else [])

        for dangerous_action in DANGEROUS_ACTIONS:
            # Simple check for inclusion in the action list
            if dangerous_action.lower() in [a.lower() for a in actions_to_check]:
                 findings.append(f"[HIGH] Explicitly allows dangerous action: {dangerous_action}. Potential for access key creation or resource deletion.")
        
    return findings

def check_for_mfa_requirement(statement):
    # this function checks that whether the allow statement contain high risk action but lacks the necessary aws:multifactorauthpresent condition 
    if statement.get('Effect')!='Allow':
        return []
    # Get the list of actions for this statement
    action = statement.get('Action')
    actions_to_check = [action] if isinstance(action, str) else (action if isinstance(action, list) else [])

    # Check if any dangerous action is present
    # This checks if any item in the action list is an exact match for a dangerous action OR ends with a wildcard
    is_dangerous_statement = any(
        (dangerous_action.lower() in [a.lower() for a in actions_to_check]) or 
        (a.endswith('*'))
        for a in actions_to_check for dangerous_action in DANGEROUS_ACTIONS
    )

    if is_dangerous_statement:
        conditions = statement.get('Condition')
        # Check if the MFA condition is missing from the statement
        if not conditions or 'Bool' not in conditions or 'aws:MultiFactorAuthPresent' not in conditions.get('Bool', {}):
            return ["CRITICAL DANGER High-risk actions are allowed WITHOUT requiring Multi-Factor Authentication (MFA). This exposes the account to major credential theft risk."]
            
    return []

def check_for_not_elements(statement):
    """Checks for the presence of NotAction or NotResource which can lead to over-permission."""
    findings = []
    
    if statement.get('Effect') == 'Allow':
        if 'NotAction' in statement:
            findings.append("HIGH DANGER Use of 'NotAction' found. This can result in unintended broad access. Use an explicit 'Action' list instead.")
        if 'NotResource' in statement:
            findings.append("HIGH DANGER Use of 'NotResource' found. This can result in unintended broad access. Use an explicit 'Resource' list instead.")
            
    return findings

def check_for_privilege_escalation_actions(statement):
    #checks for actions that allow user to modify policies leading to privilege escalation 
    findings = []

    if statement.get('Effect') == 'Allow':
        action = statement.get('Action')

        actions_to_check = [action] if isinstance(action, str) else (action if isinstance(action, list) else [])
        lower_actions_to_check = [a.lower() for a in actions_to_check]

        for escalation_action in PRIVILEGE_ESCALATION_ACTIONS:
            if escalation_action.lower() in lower_actions_to_check:
                 findings.append(f"[CRITICAL] Privilege Escalation Action Allowed: {escalation_action}. This action can modify access controls and is extremely dangerous.")
        
    return findings

def analyze_policy_content(policy_json_string):
    # this is very imp function as it will read parse and analyze the iam policy from json string 

    print("ANALYZING POLICY CONTENT")

    try:
        #first step is parse the json string directly 
        policy_data = json.loads(policy_json_string)
    except json.JSONDecodeError:
        print("ERROR INPUT IS NOT VALID FOR JSON FILE ")
        return False , [{"sid":"PARSE-ERROR", "findings":"ERROR INPUT IS NOT A VALID JSON DOCUMENT"}]    
    except Exception as e:
        print(f"OOPS THERE IS SOME ERROR PROCESSING POLICY :{e}")
        return False , [{"sid":"PROCESS-ERROR","findings":"ERROR COULD NOT PROCESS POLICY ! SORRY ITS ON ME "}]
    

    # BASIC STRUCTURE CHECK 

    if "Statement" not in policy_data or not isinstance(policy_data.get('Statement'),list):
        print("FAIL POLICY STRUCTURE MISSING REQUIRED 'STATEMENT' LIST ")
        return False , [{"sid":"STRUCTURAL-ERROR","findings":"POLICY STRUCTURE MISSING"}]
    
    
    all_findings = []
    statements = policy_data['Statement']

    for i, statement in enumerate(statements):
        sid = statement.get('Sid', f'Statement-{i+1}')
        
        # Run all security checks on the statement
        wildcard_findings = check_for_wildcards(statement)
        dangerous_findings = check_for_dangerous_actions(statement)
        mfa_findings = check_for_mfa_requirement(statement)
        not_findings = check_for_not_elements(statement)
        escalation_findings = check_for_privilege_escalation_actions(statement)
        
        if wildcard_findings or dangerous_findings or mfa_findings or not_findings or escalation_findings:
            all_findings.append({
                'sid': sid,
                'findings': wildcard_findings + dangerous_findings + mfa_findings + not_findings + escalation_findings
            })
    
    return True, all_findings


    







