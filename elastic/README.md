# ORBIT SIEM — Elastic Stack Collection, ECS Pipeline & Kibana Dashboards

Reusable Elastic Stack artifacts compatible with any Elasticsearch/Kibana 8.x or 9.x deployment.

## 1. Install the ECS Ingest Pipeline (`waf-modsec-parser`)
```bash
curl -k -u elastic:<ES_PASS> -X PUT "https://<ES_HOST>:9200/_ingest/pipeline/waf-modsec-parser"   -H "Content-Type: application/json"   --data-binary @pipelines/waf-modsec-parser.json
```

## 2. Create Strict SOC Indices (`dynamic: false`)
```bash
for f in mappings/soc-*.json; do
  idx=$(basename "$f" .json)
  curl -k -u elastic:<ES_PASS> -X PUT "https://<ES_HOST>:9200/$idx"     -H "Content-Type: application/json"     --data-binary @"$f"
done
```

## 3. Configure Filebeat on Your WAF Node
Copy `filebeat/filebeat.yml.example` to `/etc/filebeat/filebeat.yml`, point `output.elasticsearch` to your cluster, and restart `filebeat`.

## 4. Import the 6 Kibana SOC Dashboards (Optional Companion Views)
```bash
curl -u elastic:<ES_PASS> -X POST "http://<KIBANA_HOST>:5601/api/saved_objects/_import?overwrite=true"   -H "kbn-xsrf: true"   --form file=@kibana/kibana_soc_dashboards.ndjson
```
