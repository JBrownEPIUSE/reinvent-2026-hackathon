output "function_url" {
  value = aws_lambda_function_url.fn.function_url
}

output "ergo_url" {
  description = "Open this in a browser. Contains the access token: treat as a secret."
  value       = "${aws_lambda_function_url.fn.function_url}?t=${random_password.token.result}"
  sensitive   = true
}
