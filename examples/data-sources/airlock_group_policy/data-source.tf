data "airlock_group_policy" "example" {
  # Airlock 7.1.0 supports this optional read-only field.
  # include_agentic_details = true
  group_id = "00000000-0000-0000-0000-000000000000"
}
