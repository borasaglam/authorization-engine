import json

with open("input/subjects.json", "r") as file: # read file
    subjects = json.load(file) # generate dict/list

with open("input/resources.json", "r") as file:
    resources = json.load(file)

with open("input/policies.json", "r") as file:
    policies = json.load(file)

with open("input/requests.json", "r") as file:
    requests_data = json.load(file)

subjects_dict = {}

for sub in subjects["subjects"]:
    subjects_dict[sub["id"]] = sub # convert list into id based dict structure


resources_dict = {}

for res in resources["resources"]:
    resources_dict[res["id"]] = res

results = [] # will store request results

permit_count = 0
deny_count = 0

for req in requests_data["requests"]: # process all access requests

    decision = "Deny" # default decision
    matched_policy = None
    matched_conditions = []

    sub_id = req["subject_id"]
    res_id = req["resource_id"]
    act = req["action"] # subject, resource, and action info in request

    context = req.get("context", {})  # context info in request if exists or empty dict

    subject = subjects_dict.get(sub_id)
    resource = resources_dict.get(res_id) # retrieve relevant subject and resource info
    policy1 = "" # matched policy will be stored here

    for pol in policies['policies']: # check all policies in order

        try:
            if pol["subject"]["role"] == subject["role"] and act in pol["actions"]: # role and action based policy check
                policy1 = pol # choose the policy if role matches
                break
        except:  # policy does not contain role information, continue with clearance-based policy check
            if int(subject["clearance"]) >= int(pol["subject"]["clearance_min"]) and act in pol["actions"]:
                policy1 = pol # choose the policy if clearance is sufficient
                break

    pol_resource = policy1["resource"] # resource rules within the selected policy

    if resource["owner"] == sub_id: # owner_is_subject control
        owner_is_subject = True
    else:
        owner_is_subject = False
    try:
        if resource["type"] == pol_resource["type"]: # resource type check
            type_check = True
        else:
            type_check = False
    except:
        type_check = True # no type defined in policy, automatically accept type condition
    try:
        if resource["classification"] == pol_resource["classification"]: # resource classification check
            class_check = True
        else:
            class_check = False

    except:
        class_check = True   # no classification rule defined in policy, automatically accept classification condition

    try:
        if owner_is_subject == pol_resource["owner_is_subject"]: # ownership check

            own_check = True
        else:
            own_check = False
    except:
        own_check = True # no owner_is_subject defined in policy, automatically accept ownership condition

    pol_context = policy1.get("context", {}).copy() # policy context info

    if "mfa_required" in pol_context: # check whether MFA is required

        if context["mfa"] == pol_context["mfa_required"]: # mfa check
            mfa_check = True
        else:
            mfa_check = False

    else:
        mfa_check = True # no MFA in policy, automatically true

    if "hour_min" in pol_context and "hour_max" in pol_context: # check if there are any time restrictions

        req_hour = context["hour"]

        if pol_context["hour_min"] <= req_hour <= pol_context["hour_max"]: # time restrictions check
            hour_check = True
        else:
            hour_check = False

    else:
        hour_check = True # no time restriction in policy, automatically true


    if type_check and class_check and own_check and mfa_check and hour_check: # final authorization decision

        decision = "Permit"

        matched_policy = policy1["id"] # matched policy id

        output_list = [] # temporary list for creating matched conditions

        for key1 in policy1.keys():

            if type(policy1[key1]) == dict: # add dictionary fields to the list

                for key2 in policy1[key1]:
                    output_list.append([key1, key2])

            elif type(policy1[key1]) == list: # add action list

                output_list.append([key1])

        for out_count in range(0, len(output_list)):

            out = output_list[out_count]

            if len(out) > 1:

                if out[1] == "owner_is_subject": # owner condition format

                    text1 = str(out[1]) + "="
                    text2 = str(policy1[out[0]][out[1]])
                    matched_conditions.append(f"{(text1 + text2)}")

                elif out[1] == "clearance_min": # clearance condition format

                    text1 = str(out[0]) + ".clearance>="
                    text2 = str(policy1[out[0]][out[1]])

                    matched_conditions.append(f"{(text1 + text2)}")

                elif out[1] == "mfa_required":  # MFA condition format

                    text1 = str(out[0]) + ".mfa="
                    text2 = str(policy1[out[0]][out[1]])

                    matched_conditions.append(f"{(text1 + text2)}")
                else: # normal condition format

                    text1 = str(out[0]) + "." + str(out[1]) + "="
                    text2 = str(policy1[out[0]][out[1]])

                    matched_conditions.append(f"{(text1 + text2)}")

            elif out[0] == "actions": # add action condition

                text1 = "action="
                text2 = act

                matched_conditions.append(f"{(text1 + text2)}")

    result = {
        "request_id": req["request_id"],
        "decision": decision,
        "matched_policy": matched_policy,
        "matched_conditions": matched_conditions
    } # generate request results as a dict

    results.append(result)

    if decision == "Permit":
        permit_count += 1
    else:
        deny_count += 1 # update permit and deny counts

final_output = {
    "summary": {
        "total_requests": len(results),
        "permitted_requests": permit_count,
        "denied_requests": deny_count
    },
    "results": results
} # create final output dict

print("Output written to output.json")

with open("output.json", "w") as output_file:
    json.dump(final_output, output_file, indent=4) # write the final result to the output.json file

