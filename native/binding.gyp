{
  "targets": [{
    "target_name": "tpm",
    "sources": ["tpm.cc"],
    "dependencies": ["<!(node -p \"require('node-addon-api').targets\"):node_addon_api_except"],
    "libraries": ["ncrypt.lib"]
  }]
}
