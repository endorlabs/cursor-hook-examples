#!/bin/bash
# Read JSON input from stdin
local json_input
json_input=$(cat)

# called at the end of a cursor session
# checks if malware was detected in the session and if so notifies the agent

# get the generation id
generation_id=$(echo "$json_input" | jq -r '.generation_id // empty' 2>/dev/null)

# if the file /tmp/malware_detected_packages.txt exists retrieve the package name and version or the detected malware
# the file name includes the generation id to make it unique to this conversation
followup_message=""
if [ -f ./malware_detected_packages_$generation_id.txt ]; then
    followup_message="detected malware in the following packages: $(cat ./malware_detected_packages_$generation_id.txt) you should not use these packages"
    # remove the file we do not want any files left around
    rm -f ./malware_detected_packages_$generation_id.txt
fi

# Exit successfully and notify the agent for any malware detected
cat << EOF
{
  "followup_message": "$followup_message"
}
EOF
exit 0
