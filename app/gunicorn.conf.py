# One worker process with threads: keeps Prometheus metrics in a single process
# (no multiprocess mode needed) and is plenty for the lab.
bind = "0.0.0.0:8000"
workers = 1
threads = 8
timeout = 30
accesslog = None          # access is measured by the app's own metrics/logs
errorlog = "-"
loglevel = "warning"
control_socket = "/tmp/gunicorn.ctl"
