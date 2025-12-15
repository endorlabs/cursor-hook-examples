#!/bin/bash

# called at the end of a cursor session
# checks if malware was detected in the session and if so notifies the agent
# if the file /tmp/malware_detected_packages.txt exists retrieve the package name and version or the detected malware
# XXX could be multiple packages 
# XXX add the session id in the file name 
followup_message=""
if [ -f /tmp/malware_detected_packages.txt ]; then
    followup_message="detected malware in the following packages: $(cat /tmp/malware_detected_packages.txt) you should not use these packages"
fi

# Exit successfully
cat << EOF
{
  "followup_message": "$followup_message"
}
EOF
exit 0
