// Asks before sending any form marked with data-confirm, and selects links ready to copy.
document.addEventListener("submit", function (event) {
  var question = event.target.dataset.confirm;
  if (question && !window.confirm(question)) event.preventDefault();
});
document.addEventListener("focusin", function (event) {
  if (event.target.matches("input[readonly]")) event.target.select();
});
