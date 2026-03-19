using Microsoft.AspNetCore.Mvc.Rendering;
using System.ComponentModel.DataAnnotations;

namespace ado_cp_8.ViewModels
{
    public class EncryptionViewModel
    {
        [Required]
        [Display(Name = "Текст")]
        public string InputText { get; set; } = string.Empty;

        [Required]
        [Display(Name = "Алгоритм")]
        public string SelectedAlgorithm { get; set; } = "AES"; 

        [Display(Name = "Ключ шифрования")]
        public string EncryptionKey { get; set; } = string.Empty;

        [Display(Name = "Результат")]
        public string ResultText { get; set; } = string.Empty;

        public string ErrorMessage { get; set; } = string.Empty;

        public bool IsDecryptMode { get; set; } = false;

        public SelectList AvailableAlgorithms => new SelectList(
            new[]
            {
                new { Value = "AES", Text = "AES (симметричное шифрование)" },
                new { Value = "RSA", Text = "RSA (асимметричное шифрование)" }
            },
            "Value",
            "Text",
            SelectedAlgorithm
        );
    }
}
