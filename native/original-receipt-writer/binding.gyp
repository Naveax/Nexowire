{
  "targets": [
    {
      "target_name": "original_receipt_writer",
      "sources": [
        "writer.c"
      ],
      "defines": [
        "NAPI_VERSION=8",
        "_WIN32_WINNT=0x0A00"
      ],
      "msvs_settings": {
        "VCCLCompilerTool": {
          "WarningLevel": 4,
          "WarnAsError": "true",
          "RuntimeLibrary": 2,
          "AdditionalOptions": [
            "/guard:cf",
            "/GS",
            "/wd4191",
            "/wd4055"
          ]
        },
        "VCLinkerTool": {
          "AdditionalOptions": [
            "/GUARD:CF",
            "/DYNAMICBASE",
            "/NXCOMPAT",
            "/HIGHENTROPYVA"
          ]
        }
      }
    }
  ]
}
