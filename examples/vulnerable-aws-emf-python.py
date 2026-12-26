from aws_embedded_metrics import metric_scope
from prometheus_client import Counter

# MG001: unbounded user_id in Python Prometheus Counter
orders_total = Counter('python_orders_total', 'Orders processed', ['user_id', 'status'])

@metric_scope
def lambda_handler(event, context, metrics):
    user_id = event['user_id']
    order_id = event['order_id']
    # MG011: AWS CloudWatch EMF unbounded dimensions ($0.30/custom metric/month)
    metrics.put_dimensions({
        'Service': 'fulfillment',
        'user_id': user_id,
        'order_id': order_id,
    })
    metrics.put_metric('OrderLatency', 120, 'Milliseconds')
    orders_total.labels(user_id=user_id, status='ok').inc()
