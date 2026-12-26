resource "aws_s3_bucket" "public_exports" {
  bucket = "stratus-demo-public-exports-2026"
  acl    = "public-read"
}

resource "aws_ebs_volume" "unencrypted_data" {
  availability_zone = "us-east-1a"
  size              = 100
  encrypted         = false
}

resource "aws_db_instance" "public_postgres" {
  allocated_storage    = 20
  engine               = "postgres"
  engine_version       = "15.4"
  instance_class       = "db.t3.micro"
  db_name              = "appdb"
  username             = "dbadmin"
  password             = "ChangeMe123!"
  publicly_accessible  = true
  storage_encrypted    = false
  skip_final_snapshot  = true
}
