output "daily_scanner_function_name" {
  description = "Name of the daily scanner Lambda function"
  value       = aws_lambda_function.daily_scanner.function_name
}

output "daily_scanner_function_arn" {
  description = "ARN of the daily scanner Lambda function"
  value       = aws_lambda_function.daily_scanner.arn
}

output "realtime_guard_function_name" {
  description = "Name of the real-time CloudTrail guard Lambda function"
  value       = aws_lambda_function.realtime_guard.function_name
}

output "realtime_guard_function_arn" {
  description = "ARN of the real-time CloudTrail guard Lambda function"
  value       = aws_lambda_function.realtime_guard.arn
}

output "remediator_function_name" {
  description = "Name of the scoped auto-remediator Lambda function"
  value       = aws_lambda_function.remediator.function_name
}

output "remediator_function_arn" {
  description = "ARN of the scoped auto-remediator Lambda function"
  value       = aws_lambda_function.remediator.arn
}
