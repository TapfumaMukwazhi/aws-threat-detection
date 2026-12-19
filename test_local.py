"""Run the responder against saved sample events - no AWS needed."""
import json
import sys

from lambda_function import lambda_handler


class FakeEC2:
    """Pretends to be the EC2 API so remediation can be tested without AWS."""
    def revoke_security_group_ingress(self, GroupId, IpPermissions):
        print(f"  (fake EC2) revoke on {GroupId}: {IpPermissions}")


class FakeS3:
    """Pretends to be the S3 API."""
    def put_public_access_block(self, Bucket, PublicAccessBlockConfiguration):
        print(f"  (fake S3) re-lock {Bucket}: {PublicAccessBlockConfiguration}")


for path in sys.argv[1:]:
    print(f"\n===== {path} =====")
    with open(path) as fh:
        result = lambda_handler(json.load(fh), None, clients={"ec2": FakeEC2(), "s3": FakeS3()})
    print("Result:", result)
