// EXPECT: NONE
function renderSanitized(el, userHtml) {
  el.innerHTML = DOMPurify.sanitize(userHtml);
}
