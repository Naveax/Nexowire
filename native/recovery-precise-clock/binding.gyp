{
  "targets": [
    {
      "target_name": "nx_recovery_clock",
      "sources": [
        "clock.c"
      ],
      "defines": [
        "_WIN32_WINNT=0x0602",
        "NAPI_VERSION=8"
      ],
      "msvs_settings": {
        "VCCLCompilerTool": {
          "WarningLevel": 4,
          "WarnAsError": "true",
          "BufferSecurityCheck": "true",
          "AdditionalOptions": ["/guard:cf"]
        },
        "VCLinkerTool": {
          "AdditionalOptions": ["/GUARD:CF", "/DYNAMICBASE", "/NXCOMPAT", "/HIGHENTROPYVA"]
        }
      }
    }
  ]
}
