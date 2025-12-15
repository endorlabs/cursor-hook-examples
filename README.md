# Building a malware package "firewall" for Cursor 

Block cursor from installing or using malware packages using Endor Labs and cursor's hooks system

Uses three hooks: 
- *beforeShellExecution*: this is executed before Cursor runs a command. This picks up if the command is trying to instal a package, looks up the package in Endors malware feed to check if it is malware, and if yes returns a deny to the agent, so the action is blocked. Alternatively, one could do an endorctl scan and look for malware findings. The API lookup will be faster here. 
- *afterFileEdit*: this is executed after a file is edited. If the edits of the file were additions of a malware package into a manifest then, finds the newly added packages, checks with Endor if they are malware. The problem is that this is an after hook, so there is no way to block the addition, the malware package is added to the file. This hook does not have a way to return a message to the agent. But the hook below does, so this hook writes a file that says "you added malware package xyz"
- *stop*: this hooks is called as the end of a cursor agent conversation. This hook can return a message to the agent (they actually added this because we asked them to), so it checks if that file from the previous hook is created and if yes, tells the agent about it and the agent will freak out and delete the package. 

Status:
- this is written in shell, mostly vibecoded. 
- the beforeShellExecution only deals with npm needs to be extended for more langugages 
- the handoff between the afterFileEdit and stop with the file is shaky 


Does it work?
- it does, but there is a gap after the file is written and before the end of the session, during this time the agent does not know it added malware and may do something weird with it (but if it tries to install it we will block it) 
- the ability to return a message to the agent from the hook is very neat. In this way you can really guarantee that the agent will do something you want, unlike the instructions/commands/readme.mds etc that the model may or may not follow. This can be used in other use cases most likely. We may be even able to ask them to add this agent feedback in the afterFileEdit hook 

What is covered?
- cursor adds malicious package to a manifest. This can be triggered by cursor finding the latest version of a dependency that is malware, or through a prompt injection type of attack (somebody submits a malicious github issue)
- cursor tries to install a malicious package. This can be triggered the same way as above 
- cursor executes something like `pnpm install` and a malicious package is somewhere in the dependencies (as described in https://trigger.dev/blog/shai-hulud-postmortem). This currently will not be detected/blocked. One way to make it work is to use the *beforeShellExecution* hook to detect the install command, and at that point read and check the manifest files for malware dependencies, this is essentially running an endorctl scan and looking for malware findings. 
