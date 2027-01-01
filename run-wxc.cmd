@echo off

rem This is a sample script for testing purposes only!
REM Assure that the config is not agent writable.

copy AgentSandbox-wxc.config C:\AgentSandbox\#config\AgentSandbox-wxc.config

"C:\Program Files\launch-as\launch-as.exe" ^
    --user AgentSandbox ^
    --mode interactive ^
    --workspace C:\AgentSandbox ^
    --share-logon-sid ^
    --allow-caller-access ^
    -- "c:\Program Files\wxc\wxc-exec.exe" --config C:\AgentSandbox\#config\AgentSandbox-wxc.config --log-file C:\AgentSandbox\#config\AgentSandbox-wxc.log
    rem --debug

::    --allow-container-creation ^

rem -- c:\Windows\system32\cmd.exe