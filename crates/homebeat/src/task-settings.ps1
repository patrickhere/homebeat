$ErrorActionPreference = 'Stop'
$task = Get-ScheduledTask -TaskName $env:HOMEBEAT_TASK_NAME -TaskPath '\'
$settings = $task.Settings
if ($settings.DisallowStartIfOnBatteries -or $settings.StopIfGoingOnBatteries -or $settings.ExecutionTimeLimit -ne 'PT0S') {
    $settings.DisallowStartIfOnBatteries = $false
    $settings.StopIfGoingOnBatteries = $false
    $settings.ExecutionTimeLimit = 'PT0S'
    Set-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -Settings $settings | Out-Null
}
