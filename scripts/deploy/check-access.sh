#!/bin/sh
# Read-only smoke check with the actual Environment deploy role.
set -eu
export AWS_PAGER=
cluster=${ECS_CLUSTER_NAME:?}
service=${ECS_SERVICE_NAME:?}
revision=$(aws ecs describe-services --cluster "$cluster" --services "$service" \
    --query 'services[0].taskDefinition' --output text)
task=$(aws ecs list-tasks --cluster "$cluster" --service-name "$service" \
    --desired-status RUNNING --query 'taskArns[0]' --output text)
actual=$(aws ecs describe-tasks --cluster "$cluster" --tasks "$task" \
    --query 'tasks[0].taskDefinitionArn' --output text)
test "$actual" = "$revision"
group=$(aws ecs describe-task-definition --task-definition "$revision" \
    --query 'taskDefinition.containerDefinitions[0].logConfiguration.options."awslogs-group"' --output text)
prefix=$(aws ecs describe-task-definition --task-definition "$revision" \
    --query 'taskDefinition.containerDefinitions[0].logConfiguration.options."awslogs-stream-prefix"' --output text)
stream="$prefix/app/${task##*/}"
count=$(aws logs get-log-events --log-group-name "$group" --log-stream-name "$stream" \
    --limit 1 --query 'length(events)' --output text)
test "$count" -gt 0
printf 'Deployment role read %s, %s, %s and a log event from %s/%s\n' "$service" "$revision" "$task" "$group" "$stream"
