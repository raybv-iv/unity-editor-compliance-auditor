// -----------------------------------------------------------------------------
// RBVIV Systems — Unity Asset Store (70% Flat Net) Editor Extension
// Contact: 290066404+raybv-iv@users.noreply.github.com | https://github.com/raybv-iv
// Targets: Unity 2022.3 LTS & Unity 6 (6000.0+) URP / HDRP Build Hygiene
// -----------------------------------------------------------------------------

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using UnityEditor;
using UnityEngine;
using UnityEngine.Rendering;

namespace RBVIV.UnityComplianceAuditor.Editor
{
    [Serializable]
    public sealed class AssetHygieneFinding
    {
        public string assetPath;
        public string category;
        public string severity;
        public string recommendation;
    }

    public sealed class ComplianceAssetAuditorWindow : EditorWindow
    {
        private const int MaxMobileTextureDimension = 2048;
        private const int FreePreviewAssetLimit = 5;
        private const string PaidApifyCheckoutUrl = "https://apify.com/rbviv-systems/wcag-eaa-storefront-auditor";
        private const string PaidX402GatewayUrl = "https://x402-edgar-fda-mcp.rbviv-x402.workers.dev";
        private const string ComplianceHubUrl = "https://raybv-iv.github.io/eu-ai-act-fee-calculator-pages/agent-readiness.html";
        private string _paidLicenseOrApiKey = string.Empty;
        private int _maxAllowedTextureSize = MaxMobileTextureDimension;
        private bool _enforcePowerOfTwo = true;
        private Vector2 _scrollPos;
        private readonly List<AssetHygieneFinding> _findings = new List<AssetHygieneFinding>();
        private string _lastExportSummary = "Ready to audit project assets.";

        [MenuItem("Tools/RBVIV Systems/URP & HDRP Build Hygiene Auditor")]
        public static void ShowWindow()
        {
            var window = GetWindow<ComplianceAssetAuditorWindow>("RBVIV Build Auditor");
            window.minSize = new Vector2(560f, 420f);
            window.Show();
        }

        private void OnGUI()
        {
            EditorGUILayout.Space(8f);
            EditorGUILayout.LabelField("RBVIV URP/HDRP Build Hygiene & Compliance Auditor", EditorStyles.boldLabel);
            EditorGUILayout.LabelField("Publisher: RBVIV Systems (https://github.com/raybv-iv)", EditorStyles.miniLabel);
            EditorGUILayout.Space(6f);

            _maxAllowedTextureSize = EditorGUILayout.IntPopup(
                "Max Texture Cap",
                _maxAllowedTextureSize,
                new[] { "1024 px", "2048 px", "4096 px" },
                new[] { 1024, 2048, 4096 }
            );
            _enforcePowerOfTwo = EditorGUILayout.Toggle("Enforce Power-of-Two (NPOT Check)", _enforcePowerOfTwo);

            EditorGUILayout.BeginHorizontal();
            if (GUILayout.Button("Run Full Project Audit", GUILayout.Height(30f)))
            {
                RunProjectAudit();
            }
            if (GUILayout.Button("Export JSON & CSV Report", GUILayout.Height(30f)))
            {
                ExportAuditReport();
            }
            EditorGUILayout.EndHorizontal();

            _paidLicenseOrApiKey = EditorGUILayout.PasswordField("Cloud API / x402 Key", _paidLicenseOrApiKey);
            EditorGUILayout.BeginHorizontal();
            if (GUILayout.Button("Unlock Batch Cloud API (Apify PPE)"))
            {
                Application.OpenURL(PaidApifyCheckoutUrl);
            }
            if (GUILayout.Button("x402 USDC Gateway ($0.015)"))
            {
                Application.OpenURL(PaidX402GatewayUrl);
            }
            if (GUILayout.Button("Agent & EAA Scorecard"))
            {
                Application.OpenURL(ComplianceHubUrl);
            }
            EditorGUILayout.EndHorizontal();
            EditorGUILayout.HelpBox(_lastExportSummary, MessageType.Info);

            _scrollPos = EditorGUILayout.BeginScrollView(_scrollPos);
            foreach (AssetHygieneFinding finding in _findings)
            {
                EditorGUILayout.BeginVertical("box");
                EditorGUILayout.LabelField($"[{finding.severity}] {finding.category}", EditorStyles.boldLabel);
                EditorGUILayout.LabelField(finding.assetPath, EditorStyles.miniLabel);
                EditorGUILayout.LabelField(finding.recommendation, EditorStyles.wordWrappedLabel);
                EditorGUILayout.EndVertical();
            }
            EditorGUILayout.EndScrollView();
        }

        public List<AssetHygieneFinding> RunProjectAudit()
        {
            _findings.Clear();
            AuditRenderPipelineAsset();
            AuditTextures();
            AuditPrefabsForMissingScripts();
            if (string.IsNullOrWhiteSpace(_paidLicenseOrApiKey) && _findings.Count > FreePreviewAssetLimit)
            {
                int hiddenCount = _findings.Count - FreePreviewAssetLimit;
                _findings.RemoveRange(FreePreviewAssetLimit, hiddenCount);
                _lastExportSummary = $"Free preview capped at {FreePreviewAssetLimit} findings ({hiddenCount} additional project findings gated). Connect an Apify PPE or x402 key above for full-project batch export.";
            }
            else
            {
                _lastExportSummary = $"Audit complete: {_findings.Count} actionable findings across project.";
            }
            return _findings;
        }

        private void AuditRenderPipelineAsset()
        {
            RenderPipelineAsset activeRp = GraphicsSettings.currentRenderPipeline;
            if (activeRp == null)
            {
                _findings.Add(new AssetHygieneFinding
                {
                    assetPath = "ProjectSettings/GraphicsSettings.asset",
                    category = "RenderPipeline",
                    severity = "WARNING",
                    recommendation = "Built-in pipeline active; assign a URP or HDRP RenderPipelineAsset if targeting modern SRP Stripping."
                });
            }
        }

        private void AuditTextures()
        {
            string[] guids = AssetDatabase.FindAssets("t:Texture2D", new[] { "Assets" });
            foreach (string guid in guids)
            {
                string path = AssetDatabase.GUIDToAssetPath(guid);
                var importer = AssetImporter.GetAtPath(path) as TextureImporter;
                if (importer == null) continue;

                if (importer.textureCompression == TextureImporterCompression.Uncompressed)
                {
                    _findings.Add(new AssetHygieneFinding
                    {
                        assetPath = path,
                        category = "UncompressedTexture",
                        severity = "HIGH",
                        recommendation = "Enable ASTC / BC7 texture compression to prevent VRAM bloat."
                    });
                }

                if (importer.maxTextureSize > _maxAllowedTextureSize)
                {
                    _findings.Add(new AssetHygieneFinding
                    {
                        assetPath = path,
                        category = "OversizedTextureBudget",
                        severity = "MEDIUM",
                        recommendation = $"Clamp maxTextureSize from {importer.maxTextureSize} down to {_maxAllowedTextureSize}."
                    });
                }

                if (_enforcePowerOfTwo && importer.npotScale == TextureImporterNPOTScale.None && importer.textureType != TextureImporterType.Sprite)
                {
                    _findings.Add(new AssetHygieneFinding
                    {
                        assetPath = path,
                        category = "NonPowerOfTwoTexture",
                        severity = "MEDIUM",
                        recommendation = "Set npotScale to ToNearest for GPU mipmap & block-compression alignment."
                    });
                }
            }
        }

        private void AuditPrefabsForMissingScripts()
        {
            string[] prefabGuids = AssetDatabase.FindAssets("t:Prefab", new[] { "Assets" });
            foreach (string guid in prefabGuids)
            {
                string path = AssetDatabase.GUIDToAssetPath(guid);
                GameObject root = AssetDatabase.LoadAssetAtPath<GameObject>(path);
                if (root == null) continue;

                int missingCount = GameObjectUtility.GetMonoBehavioursWithMissingScriptCount(root);
                foreach (Transform child in root.GetComponentsInChildren<Transform>(true))
                {
                    if (child.gameObject != root)
                    {
                        missingCount += GameObjectUtility.GetMonoBehavioursWithMissingScriptCount(child.gameObject);
                    }
                }

                if (missingCount > 0)
                {
                    _findings.Add(new AssetHygieneFinding
                    {
                        assetPath = path,
                        category = "MissingMonoBehaviourScript",
                        severity = "CRITICAL",
                        recommendation = $"Remove or rebind {missingCount} broken MonoBehaviour reference(s) before player build."
                    });
                }
            }
        }

        public string ExportAuditReport()
        {
            string outDir = Path.Combine(Directory.GetParent(Application.dataPath)!.FullName, "BuildComplianceReports");
            Directory.CreateDirectory(outDir);

            var csv = new StringBuilder();
            csv.AppendLine("Severity,Category,AssetPath,Recommendation");
            foreach (AssetHygieneFinding f in _findings.OrderBy(x => x.assetPath, StringComparer.Ordinal))
            {
                csv.AppendLine($""{f.severity}","{f.category}","{f.assetPath.Replace(""", """")}","{f.recommendation.Replace(""", """")}"");
            }

            string csvPath = Path.Combine(outDir, "unity_build_hygiene_report.csv");
            byte[] bytes = Encoding.UTF8.GetBytes(csv.ToString());
            File.WriteAllBytes(csvPath, bytes);
            string digest = BitConverter.ToString(SHA256.Create().ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();

            _lastExportSummary = $"Exported {_findings.Count} findings (SHA-256: {digest.Substring(0, 16)}...)";
            return csvPath;
        }
    }
}
