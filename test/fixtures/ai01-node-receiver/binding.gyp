{
  "targets": [
    {
      "target_name": "receiver",
      "sources": [
        "receiver.c"
      ],
      "defines": [
        "NAPI_VERSION=8"
      ],
      "msvs_settings": {
        "VCCLCompilerTool": {
          "WarningLevel": 4,
          "WarnAsError": "true",
          "RuntimeLibrary": 2
        }
      }
    }
  ]
}
