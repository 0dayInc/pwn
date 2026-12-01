# frozen_string_literal: true

module PWN
  module Cloud
    # This file, using the autoload directive loads AWS modules
    # into memory only when they're needed. For more information, see:
    # http://www.rubyinside.com/ruby-techniques-revealed-autoload-1652.html
    module AWS
      autoload :ACM, 'pwn/cloud/aws/acm'
      autoload :APIGateway, 'pwn/cloud/aws/api_gateway'
      autoload :ApplicationAutoScaling, 'pwn/cloud/aws/application_auto_scaling'
      autoload :ApplicationDiscoveryService, 'pwn/cloud/aws/application_discovery_service'
      autoload :AppStream, 'pwn/cloud/aws/app_stream'
      autoload :AutoScaling, 'pwn/cloud/aws/auto_scaling'
      autoload :Batch, 'pwn/cloud/aws/batch'
      autoload :Budgets, 'pwn/cloud/aws/budgets'
      autoload :CloudFormation, 'pwn/cloud/aws/cloud_formation'
      autoload :CloudFront, 'pwn/cloud/aws/cloud_front'
      autoload :CloudHSM, 'pwn/cloud/aws/cloud_hsm'
      autoload :CloudSearch, 'pwn/cloud/aws/cloud_search'
      autoload :CloudSearchDomain, 'pwn/cloud/aws/cloud_search_domain'
      autoload :CloudTrail, 'pwn/cloud/aws/cloud_trail'
      autoload :CloudWatch, 'pwn/cloud/aws/cloud_watch'
      autoload :CloudWatchEvents, 'pwn/cloud/aws/cloud_watch_events'
      autoload :CloudWatchLogs, 'pwn/cloud/aws/cloud_watch_logs'
      autoload :CodeBuild, 'pwn/cloud/aws/code_build'
      autoload :CodeCommit, 'pwn/cloud/aws/code_commit'
      autoload :CodeDeploy, 'pwn/cloud/aws/code_deploy'
      autoload :CodePipeline, 'pwn/cloud/aws/code_pipeline'
      autoload :CognitoIdentity, 'pwn/cloud/aws/cognito_identity'
      autoload :CognitoIdentityProvider, 'pwn/cloud/aws/cognito_identity_provider'
      autoload :CognitoSync, 'pwn/cloud/aws/cognito_sync'
      autoload :ConfigService, 'pwn/cloud/aws/config_service'
      autoload :DataPipeline, 'pwn/cloud/aws/data_pipleline'
      autoload :DatabaseMigrationService, 'pwn/cloud/aws/database_migration_service'
      autoload :DeviceFarm, 'pwn/cloud/aws/device_farm'
      autoload :DirectConnect, 'pwn/cloud/aws/direct_connect'
      autoload :DirectoryService, 'pwn/cloud/aws/directory_service'
      autoload :DynamoDB, 'pwn/cloud/aws/dynamo_db'
      autoload :DynamoDBStreams, 'pwn/cloud/aws/dynamo_db_streams'
      autoload :EC2, 'pwn/cloud/aws/ec2'
      autoload :ECR, 'pwn/cloud/aws/ecr'
      autoload :ECS, 'pwn/cloud/aws/ecs'
      autoload :EFS, 'pwn/cloud/aws/efs'
      autoload :EMR, 'pwn/cloud/aws/emr'
      autoload :ElastiCache, 'pwn/cloud/aws/elasti_cache'
      autoload :ElasticBeanstalk, 'pwn/cloud/aws/elastic_beanstalk'
      autoload :ElasticLoadBalancing, 'pwn/cloud/aws/elastic_load_balancing'
      autoload :ElasticLoadBalancingV2, 'pwn/cloud/aws/elastic_load_balancing_v2'
      autoload :ElasticsearchService, 'pwn/cloud/aws/elasticsearch_service'
      autoload :Firehose, 'pwn/cloud/aws/firehose'
      autoload :GameLift, 'pwn/cloud/aws/game_lift'
      autoload :Glacier, 'pwn/cloud/aws/glacier'
      autoload :Health, 'pwn/cloud/aws/health'
      autoload :IAM, 'pwn/cloud/aws/iam'
      autoload :ImportExport, 'pwn/cloud/aws/import_export'
      autoload :Inspector, 'pwn/cloud/aws/inspector'
      autoload :IoT, 'pwn/cloud/aws/iot'
      autoload :IoTDataPlane, 'pwn/cloud/aws/iot_data_plane'
      autoload :KMS, 'pwn/cloud/aws/kms'
      autoload :Kinesis, 'pwn/cloud/aws/kinesis'
      autoload :KinesisAnalytics, 'pwn/cloud/aws/kinesis_analytics'
      autoload :Lambda, 'pwn/cloud/aws/lambda'
      autoload :Lex, 'pwn/cloud/aws/lex'
      autoload :Lightsail, 'pwn/cloud/aws/lightsail'
      autoload :MachineLearning, 'pwn/cloud/aws/machine_learning'
      autoload :MarketplaceCommerceAnalytics, 'pwn/cloud/aws/marketplace_commerce_analytics'
      autoload :MarketplaceMetering, 'pwn/cloud/aws/marketplace_metering'
      autoload :Pinpoint, 'pwn/cloud/aws/pinpoint'
      autoload :Polly, 'pwn/cloud/aws/polly'
      autoload :RDS, 'pwn/cloud/aws/rds'
      autoload :Redshift, 'pwn/cloud/aws/redshift'
      autoload :Rekognition, 'pwn/cloud/aws/rekognition'
      autoload :Route53, 'pwn/cloud/aws/route53'
      autoload :Route53Domains, 'pwn/cloud/aws/route53_domains'
      autoload :S3, 'pwn/cloud/aws/s3'
      autoload :SES, 'pwn/cloud/aws/ses'
      autoload :SNS, 'pwn/cloud/aws/sns'
      autoload :SQS, 'pwn/cloud/aws/sqs'
      autoload :SSM, 'pwn/cloud/aws/ssm'
      autoload :STS, 'pwn/cloud/aws/sts'
      autoload :SWF, 'pwn/cloud/aws/swf'
      autoload :ServiceCatalog, 'pwn/cloud/aws/service_catalog'
      autoload :Shield, 'pwn/cloud/aws/shield'
      autoload :SimpleDB, 'pwn/cloud/aws/simple_db'
      autoload :Snowball, 'pwn/cloud/aws/snowball'
      autoload :States, 'pwn/cloud/aws/states'
      autoload :StorageGateway, 'pwn/cloud/aws/storage_gateway'
      autoload :Support, 'pwn/cloud/aws/support'
      autoload :WAF, 'pwn/cloud/aws/waf'
      autoload :WAFRegional, 'pwn/cloud/aws/waf_regional'
      autoload :Workspaces, 'pwn/cloud/aws/workspaces'
      autoload :XRay, 'pwn/cloud/aws/x_ray'

      # Display a List of Every PWN::Cloud::AWS Module

      # Author(s):: 0day Inc. <support@0dayinc.com>

      public_class_method def self.authors
        "AUTHOR(S):\n  0day Inc. <support@0dayinc.com>\n"
      end

      public_class_method def self.help
        puts "USAGE:
          # Display a List of Every PWN::Cloud::AWS Module
          #{self}.authors
        "
        constants.sort
      end
    end
  end
end
