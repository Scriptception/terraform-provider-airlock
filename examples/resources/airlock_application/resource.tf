resource "airlock_application" "example" {
  category_id = "0000000000" # Existing category or subcategory ID.
  name        = "tf-example-application"
  version     = "1"
}
