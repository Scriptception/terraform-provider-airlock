provider "airlock" {
  # For Airlock 7.0.2 and 7.1.0 group proxy changes.
  group_proxy_settings_encoding = "json"
  url                           = "https://airlock.example.com:3129"
}
