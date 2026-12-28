$a = 'aHR0cHM6Ly9hc3NldHMuZXhhbXBsZS5uZXQvaW1nL2xvZ28udHh0'
$b = 'MTk4LjUxLjEwMC4yMw=='
Write-Output ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($a)))
Write-Output ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($b)))
