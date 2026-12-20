terraform {
  required_version = ">= 1.10"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.4"
    }
  }

  # Remote state in the hardened bucket from terraform/bootstrap.
  # The bucket name contains the account ID, so it is NOT hard-coded here:
  #   terraform init -backend-config="bucket=tfstate-<ACCOUNT_ID>-us-east-2"
  backend "s3" {
    key          = "threat-detection/terraform.tfstate"
    region       = "us-east-2"
    encrypt      = true
    use_lockfile = true # S3-native state locking: two applies can't run at once
  }
}

locals {
  tags = {
    Project   = "aws-threat-detection"
    ManagedBy = "terraform"
  }
}

# Main region: the responder, detection rules, alerts, and the trail all live here.
provider "aws" {
  region = "us-east-2"
  default_tags {
    tags = local.tags
  }
}

# Root console sign-in events are delivered in us-east-1, so the forwarding rule lives there.
provider "aws" {
  alias  = "use1"
  region = "us-east-1"
  default_tags {
    tags = local.tags
  }
}
