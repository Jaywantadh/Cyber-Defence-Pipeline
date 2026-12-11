param(
    [Parameter(Position = 0, ValueFromRemainingArguments = $true)]
    [string[]]$Rest
)
python "$PSScriptRoot\scripts\iris_ctl.py" @Rest
exit $LASTEXITCODE
