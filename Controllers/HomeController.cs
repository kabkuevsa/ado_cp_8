using ado_cp_8.Models;
using ado_cp_8.Services;
using ado_cp_8.ViewModels;
using Microsoft.AspNetCore.Mvc;
using System.Diagnostics;

namespace ado_cp_8.Controllers
{
    public class HomeController : Controller
    {
        private readonly ILogger<HomeController> _logger;
        private readonly EncryptionService _encryptionService;

        public HomeController(ILogger<HomeController> logger, EncryptionService encryptionService)
        {
            _logger = logger;
            _encryptionService = encryptionService;
        }

        [HttpGet]
        public IActionResult Index()
        {
            var model = new EncryptionViewModel();
            return View(model);
        }

        [HttpPost]
        [ValidateAntiForgeryToken]
        public IActionResult Index(EncryptionViewModel model)
        {
            model.ErrorMessage = string.Empty;
            model.ResultText = string.Empty;

            if (!ModelState.IsValid)
            {
                return View(model);
            }

            try
            {
                if (model.SelectedAlgorithm == "AES")
                {
                    if (model.IsDecryptMode)
                    {
                        // Дешифрование AES
                        if (string.IsNullOrEmpty(model.EncryptionKey))
                        {
                            model.ErrorMessage = "Для дешифрования AES необходимо ввести ключ.";
                            return View(model);
                        }
                        model.ResultText = _encryptionService.DecryptAes(model.InputText, model.EncryptionKey);
                    }
                    else
                    {

                        string keyToUse = model.EncryptionKey;

                        if (string.IsNullOrEmpty(keyToUse))
                        {
                            var randomBytes = new byte[16];
                            using (var rng = System.Security.Cryptography.RandomNumberGenerator.Create())
                            {
                                rng.GetBytes(randomBytes);
                            }
                            keyToUse = Convert.ToBase64String(randomBytes).Substring(0, 16);
                            model.EncryptionKey = keyToUse; 
                        }

                        model.ResultText = _encryptionService.EncryptAes(model.InputText, keyToUse);
                    }
                }
                else if (model.SelectedAlgorithm == "RSA")
                {
                    if (model.IsDecryptMode)
                    {
                        if (string.IsNullOrEmpty(model.EncryptionKey))
                        {
                            model.ErrorMessage = "Для дешифрования RSA необходимо ввести Приватный ключ (XML).";
                            return View(model);
                        }
                        model.ResultText = _encryptionService.DecryptRsa(model.InputText, model.EncryptionKey);
                    }
                    else
                    {
                        string publicKeyXml = null;
                        if (!string.IsNullOrEmpty(model.EncryptionKey))
                        {
                            publicKeyXml = model.EncryptionKey;
                        }

                        var result = _encryptionService.EncryptRsa(model.InputText, publicKeyXml);

                        model.ResultText = result.encryptedData;

                        if (string.IsNullOrEmpty(publicKeyXml) && !string.IsNullOrEmpty(result.privateKeyXml))
                        {
                            model.EncryptionKey = result.privateKeyXml;
                        }
                        else if (!string.IsNullOrEmpty(publicKeyXml) && string.IsNullOrEmpty(result.privateKeyXml))
                        {
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                model.ErrorMessage = $"Ошибка: {ex.Message}";
                _logger.LogError(ex, "Ошибка при шифровании/дешифровании");
            }

            return View(model);
        }

        public IActionResult Privacy()
        {
            return View();
        }

        [ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
        public IActionResult Error()
        {
            return View(new ErrorViewModel { RequestId = Activity.Current?.Id ?? HttpContext.TraceIdentifier });
        }
    }
}
