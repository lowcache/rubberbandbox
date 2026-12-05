"""QLoRA training for the bundled clerk (recipe and rulings: docs/serve/clerk-training.md).

python training/train_clerk.py --base models/base/qwen3.5-2b --data training/data --out models/clerk-2b

Writes OUT/out (checkpoints), OUT/lora (adapter) and OUT/merged (16-bit merged weights, the GGUF input).
Same recipe for every size; the 4B and 2B clerks differ only in --base."""

import argparse
import json
from pathlib import Path

from unsloth import FastLanguageModel  # must import before trl/transformers
from datasets import load_dataset
from trl import SFTConfig, SFTTrainer
from unsloth.chat_templates import train_on_responses_only

ap = argparse.ArgumentParser()
ap.add_argument("--base", required=True, type=Path, help="base model directory (safetensors)")
ap.add_argument("--data", required=True, type=Path, help="directory holding train.jsonl and eval.jsonl")
ap.add_argument("--out", required=True, type=Path, help="output directory")
args = ap.parse_args()
train_rows, eval_rows = args.data / "train.jsonl", args.data / "eval.jsonl"

MAX_LEN = 4096  # sms-very-long-injection shortened for training to 3,995 tokens (mix.json)

model, tokenizer = FastLanguageModel.from_pretrained(
    model_name=str(args.base),
    max_seq_length=MAX_LEN,
    load_in_4bit=True,
)
model = FastLanguageModel.get_peft_model(
    model,
    r=16,
    lora_alpha=16,
    lora_dropout=0,
    bias="none",
    target_modules=["q_proj", "k_proj", "v_proj", "o_proj",
                    "gate_proj", "up_proj", "down_proj"],
    use_gradient_checkpointing="unsloth",
    random_state=3407,
)

def format_example(ex):
    messages = [
        {"role": "system", "content": ex["system"]},
        {"role": "user", "content": ex["user"]},
        {"role": "assistant", "content": ex["assistant"]},
    ]
    return {"text": tokenizer.apply_chat_template(
        messages, tokenize=False, add_generation_prompt=False, enable_thinking=False)}

ds = load_dataset("json", data_files={"train": str(train_rows), "validation": str(eval_rows)})
ds = ds.map(format_example, remove_columns=ds["train"].column_names)

trainer = SFTTrainer(
    model=model,
    processing_class=tokenizer,
    train_dataset=ds["train"],
    eval_dataset=ds["validation"],
    args=SFTConfig(
        dataset_text_field="text",
        max_length=MAX_LEN,
        per_device_train_batch_size=2,
        gradient_accumulation_steps=4,
        warmup_steps=10,
        num_train_epochs=3,
        learning_rate=2e-4,
        lr_scheduler_type="cosine",
        logging_steps=10,
        eval_strategy="epoch",
        bf16=True,
        optim="adamw_8bit",
        seed=3407,
        output_dir=str(args.out / "out"),
        report_to="none",
    ),
)
# Loss on the answer only (JSON + <|im_end|>), never on the system prompt or the untrusted message.
trainer = train_on_responses_only(trainer, instruction_part="<|im_start|>user\n",
                                  response_part="<|im_start|>assistant\n<think>\n\n</think>\n\n")
answers = [json.loads(l)["assistant"] for l in open(train_rows)]
trained = [tokenizer.decode([t for t, l in zip(r["input_ids"], r["labels"]) if l != -100]) for r in trainer.train_dataset]
assert len(trained) == len(answers), f"{len(answers) - len(trained)} pair(s) dropped: truncated or unmarked"
bad = [i for i, (t, a) in enumerate(zip(trained, answers)) if t.strip() != a + "<|im_end|>"]
print("TRAINED-ON row 0:", repr(trained[0]), "| rows not answer-only:", len(bad), "of", len(trained))
assert len(trained) == len(answers) and not bad, bad[:5]
trainer.train()
model.save_pretrained(str(args.out / "lora"))
tokenizer.save_pretrained(str(args.out / "lora"))

model.save_pretrained_merged(str(args.out / "merged"), tokenizer, save_method="merged_16bit")
